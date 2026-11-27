import json
from datetime import datetime, timezone
from flask import (
    Blueprint, render_template, request, redirect, url_for,
    session, g, flash, jsonify, current_app, Response, stream_with_context
)

from models import (
    AppConfig, User, SchoolGroup, Grade, Stream, Subject,
    Semester, Department, Course, SystemMetric, ActivityLog,
    TimetableEntry, Exam, StudentSection, SecurityAuditLog
)
from extensions import db, limiter
from utils import log_activity, calculate_growth
from security import login_required, role_required, validate_password_policy, get_client_ip
from init_db_realistic import create_realistic_data, clear_database


def get_exam_section_label(exam_name):
    exam_name = (exam_name or '').strip()
    if not exam_name:
        return None

    lowered_name = exam_name.lower()
    section_names = [
        name for (name,) in db.session.query(StudentSection.name)
        .filter(StudentSection.name.isnot(None))
        .all()
    ]

    for section_name in sorted(section_names, key=len, reverse=True):
        lowered_section = section_name.lower()
        if lowered_name == lowered_section or lowered_name.startswith(f"{lowered_section} - "):
            return lowered_section

    return None


def get_student_visible_exams(student):
    if not student or not student.section:
        return []

    section_name = (student.section.name or '').lower()
    grade_name = (student.section.grade.name or '').lower() if student.section.grade else ''
    department_id = student.section.department_id

    exams = Exam.query.options(
        db.joinedload(Exam.subject),
        db.joinedload(Exam.course),
        db.joinedload(Exam.seating_plans)
    ).order_by(Exam.date.asc()).all()

    seating_matches = [
        exam for exam in exams
        if any(seating.student_id == student.id for seating in exam.seating_plans)
    ]
    if seating_matches:
        return seating_matches

    section_named_matches = [
        exam for exam in exams
        if section_name and get_exam_section_label(exam.name) == section_name
    ]
    if section_named_matches:
        return section_named_matches

    if department_id:
        department_matches = [
            exam for exam in exams
            if exam.course and exam.course.department_id == department_id
        ]
        if department_matches:
            return department_matches

    if grade_name:
        grade_matches = [
            exam for exam in exams
            if grade_name in (exam.name or '').lower()
        ]
        if grade_matches:
            return grade_matches

    return []


main_bp = Blueprint('main', __name__)


@main_bp.route('/')
def index():
    if 'user_id' not in session:
        return redirect(url_for('main.login'))

    role = session.get('role')
    if role == 'admin':
        return redirect(url_for('main.admin_dashboard'))
    elif role == 'teacher':
        return redirect(url_for('attendance.attendance_page'))
    elif role == 'student':
        return redirect(url_for('main.student_dashboard'))
    return redirect(url_for('main.login'))


@main_bp.route('/setup', methods=['GET', 'POST'])
def setup():
    try:
        if AppConfig.query.filter_by(key='setup_complete', value='true').first():
            return redirect(url_for('main.login'))
    except Exception:
        pass

    if request.method == 'POST':
        try:
            payload_str = request.form.get('payload')
            data = json.loads(payload_str)

            admin_data = data['admin']
            is_valid_pw, pw_msg = validate_password_policy(admin_data.get('password', ''))
            if not is_valid_pw:
                return jsonify({'status': 'error', 'message': pw_msg}), 400

            with db.session.begin_nested():
                admin_email = admin_data.get('email', f"{admin_data['username']}@example.com")
                admin = User(
                    username=admin_data['username'].strip(),
                    email=admin_email.strip(),
                    role='admin'
                )
                admin.set_password(admin_data['password'])
                db.session.add(admin)

                details = data['details']
                configs = [
                    AppConfig(key='app_mode', value=data['mode']),
                    AppConfig(key='institute_name', value=details['institute_name']),
                    AppConfig(key='working_days', value=json.dumps(details['working_days'])),
                    AppConfig(key='period_duration', value=details['period_duration']),
                    AppConfig(key='start_time', value=details['start_time']),
                    AppConfig(key='end_time', value=details['end_time']),
                    AppConfig(key='breaks', value=json.dumps(details['breaks']))
                ]
                db.session.add_all(configs)

                if data['mode'] == 'school':
                    for group_data in data['structure']:
                        new_group = SchoolGroup(name=group_data['name'])
                        db.session.add(new_group)
                        db.session.flush()
                        for grade_data in group_data['grades']:
                            db.session.add(Grade(name=grade_data['name'], group_id=new_group.id))
                        for stream_data in group_data['streams']:
                            new_stream = Stream(name=stream_data['name'], group_id=new_group.id)
                            db.session.add(new_stream)
                            db.session.flush()
                            for subject_data in stream_data['subjects']:
                                db.session.add(Subject(
                                    name=subject_data['name'],
                                    code=subject_data['code'],
                                    weekly_hours=subject_data['hours'],
                                    is_elective=subject_data['is_elective'],
                                    stream_id=new_stream.id
                                ))

                elif data['mode'] == 'college':
                    for sem_data in data['structure']:
                        new_sem = Semester(name=sem_data['name'])
                        db.session.add(new_sem)
                        db.session.flush()
                        for dept_data in sem_data['departments']:
                            new_dept = Department(name=dept_data['name'], semester_id=new_sem.id)
                            db.session.add(new_dept)
                            db.session.flush()
                            for course_data in dept_data['courses']:
                                db.session.add(Course(
                                    name=course_data['name'],
                                    code=course_data['code'],
                                    credits=course_data['credits'],
                                    course_type=course_data['type'],
                                    department_id=new_dept.id
                                ))

                db.session.add(AppConfig(key='setup_complete', value='true'))

            db.session.commit()
            log_activity('info', f"System setup completed for {details['institute_name']}.")
            SecurityAuditLog.log_event(
                action='SYSTEM_SETUP_COMPLETED',
                details=f"Initial admin '{admin.username}' created for '{details['institute_name']}'",
                user=admin,
                ip_address=get_client_ip(),
                severity='INFO'
            )

            db.session.add_all([
                SystemMetric(key='total_students', value=0),
                SystemMetric(key='total_teachers', value=0),
                SystemMetric(key='total_subjects', value=Subject.query.count() + Course.query.count()),
                SystemMetric(key='classes_scheduled', value=0)
            ])
            db.session.commit()

            flash('Setup complete! Please log in with your new admin account.', 'success')
            return jsonify({'status': 'success', 'redirect': url_for('main.login')})

        except Exception as e:
            db.session.rollback()
            current_app.logger.error(f"ERROR during setup: {e}")
            return jsonify({'status': 'error', 'message': 'Setup failed due to invalid input or server error.'}), 500

    return render_template('setup.html')


@main_bp.route('/generate-fake-data', methods=['POST'])
def generate_fake_data():
    setup_done = AppConfig.query.filter_by(key='setup_complete', value='true').first()
    if setup_done and (session.get('role') != 'admin' or 'user_id' not in session):
        SecurityAuditLog.log_event(
            action='UNAUTHORIZED_DATA_WIPE_ATTEMPT',
            details='Blocked unauthenticated/non-admin attempt to trigger /generate-fake-data',
            ip_address=get_client_ip(),
            severity='CRITICAL'
        )
        return jsonify({'status': 'error', 'message': 'Forbidden: Admin privileges required.'}), 403

    client_ip = get_client_ip()
    actor = User.query.get(session['user_id']) if session.get('user_id') else None

    def event(kind, message=None, **extra):
        payload = {"type": kind, **extra}
        if message is not None:
            payload["message"] = message
        return f"data: {json.dumps(payload)}\n\n"

    def log_line(message):
        return event("log", message)

    @stream_with_context
    def generate():
        try:
            current_app.config['FAKE_DATA_RUNNING'] = True
            yield log_line("Starting realistic dataset generation...")
            db.create_all()

            yield log_line("Clearing existing database...")
            clear_database()
            yield log_line("Database cleared")

            yield log_line("Creating semesters, departments, classrooms, staff, students, and exams...")
            data = create_realistic_data()

            SecurityAuditLog.log_event(
                action='DATABASE_SEEDED_DEMO',
                details=f"Generated {len(data['students'])} students, {len(data['teachers'])} teachers, {len(data.get('exams', []))} exams",
                user=actor,
                ip_address=client_ip,
                severity='WARNING'
            )

            yield log_line(
                f"Created {len(data['students'])} students, {len(data['teachers'])} teachers, "
                f"{len(data['classrooms'])} classrooms, {len(data['courses'])} courses, and {len(data.get('exams', []))} exams."
            )

            session.clear()
            yield log_line("Dataset generation completed. Redirecting to login...")
            yield event("done", redirect=url_for('main.login'))

        except Exception as e:
            db.session.rollback()
            current_app.logger.error(f"FAKER ERROR: {e}")
            yield log_line("ERROR: Dataset generation failed. Check server logs.")
            yield event("error", message="Dataset generation failed.")

        finally:
            current_app.config['FAKE_DATA_RUNNING'] = False

    return Response(generate(), mimetype='text/event-stream')


@main_bp.route('/reset', methods=['POST'])
@role_required('admin')
def reset_system():
    """POST-only admin system wipe with tamper-evident audit logging."""
    try:
        admin_user = User.query.get(session.get('user_id'))
        admin_name = admin_user.username if admin_user else 'unknown'
        client_ip = get_client_ip()

        db.create_all()
        clear_database()
        session.clear()

        SecurityAuditLog.log_event(
            action='SYSTEM_RESET_EXECUTED',
            details=f"Full database reset triggered by admin '{admin_name}'",
            ip_address=client_ip,
            severity='CRITICAL'
        )

        return jsonify({
            'status': 'success',
            'redirect': url_for('main.setup'),
            'message': 'All data deleted successfully.'
        })
    except Exception as e:
        db.session.rollback()
        current_app.logger.error(f"RESET ERROR: {e}")
        return jsonify({
            'status': 'error',
            'message': 'Failed to reset system.'
        }), 500


@main_bp.route('/login', methods=['GET', 'POST'])
@limiter.limit("10 per minute", methods=["POST"])
def login():
    if 'user_id' in session:
        role = session.get('role')
        if role == 'admin':
            return redirect(url_for('main.admin_dashboard'))
        elif role == 'teacher':
            return redirect(url_for('attendance.attendance_page'))
        elif role == 'student':
            return redirect(url_for('main.student_dashboard'))
        return redirect(url_for('main.dashboard'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        client_ip = get_client_ip()

        user = User.query.filter_by(username=username).first()

        # 1. Check account lockout before verifying password
        if user and user.is_locked():
            SecurityAuditLog.log_event(
                action='LOGIN_BLOCKED_LOCKOUT',
                details=f"Locked account '{username}' login attempt blocked",
                user=user,
                ip_address=client_ip,
                severity='WARNING'
            )
            flash('Account temporarily locked due to multiple failed login attempts. Try again later.', 'error')
            return render_template('login.html'), 429

        # 2. Verify credentials
        if user and user.check_password(password):
            if not user.is_active:
                SecurityAuditLog.log_event(
                    action='LOGIN_BLOCKED_INACTIVE',
                    details=f"Disabled account '{username}' attempted login",
                    user=user,
                    ip_address=client_ip,
                    severity='WARNING'
                )
                flash('This account has been deactivated. Contact the administrator.', 'error')
                return render_template('login.html'), 403

            # Reset brute-force counter & prevent Session Fixation
            user.reset_failed_logins(ip_address=client_ip)
            db.session.commit()

            session.clear()
            session.permanent = True
            session['user_id'] = user.id
            session['username'] = user.username
            session['role'] = user.role

            log_activity('info', f"User '{user.username}' logged in.")
            SecurityAuditLog.log_event(
                action='LOGIN_SUCCESS',
                details=f"User '{user.username}' ({user.role}) authenticated",
                user=user,
                ip_address=client_ip,
                severity='INFO'
            )

            if user.role == 'admin':
                return redirect(url_for('main.admin_dashboard'))
            elif user.role == 'teacher':
                return redirect(url_for('attendance.attendance_page'))
            elif user.role == 'student':
                return redirect(url_for('main.student_dashboard'))
            return redirect(url_for('main.dashboard'))

        else:
            # 3. Handle failed login attempt
            if user:
                max_attempts = current_app.config.get('MAX_FAILED_LOGINS', 5)
                lockout_mins = current_app.config.get('LOCKOUT_MINUTES', 15)
                user.register_failed_login(max_attempts=max_attempts, lockout_minutes=lockout_mins)
                db.session.commit()

                severity = 'CRITICAL' if user.is_locked() else 'WARNING'
                SecurityAuditLog.log_event(
                    action='LOGIN_FAILED',
                    details=f"Failed login for '{username}' (attempt {user.failed_login_attempts}/{max_attempts})",
                    user=user,
                    ip_address=client_ip,
                    severity=severity
                )
            else:
                SecurityAuditLog.log_event(
                    action='LOGIN_FAILED_UNKNOWN_USER',
                    details=f"Failed login attempt for non-existent username '{username[:40]}'",
                    ip_address=client_ip,
                    severity='WARNING'
                )

            flash('Invalid username or password.', 'error')

    return render_template('login.html')


@main_bp.route('/logout', methods=['GET', 'POST'])
def logout():
    user = User.query.get(session['user_id']) if session.get('user_id') else None
    username = session.get('username', 'unknown')
    log_activity('info', f"User '{username}' logged out.")
    SecurityAuditLog.log_event(
        action='LOGOUT',
        details=f"User '{username}' signed out",
        user=user,
        ip_address=get_client_ip(),
        severity='INFO'
    )
    session.clear()
    flash('You have been logged out.', 'success')
    return redirect(url_for('main.login'))


@main_bp.route('/admin-dashboard')
@role_required('admin')
def admin_dashboard():
    """Admin dashboard with full system statistics"""
    stats = {
        'teachers': User.query.filter_by(role='teacher').count(),
        'total_students': User.query.filter_by(role='student').count(),
        'classes_scheduled': TimetableEntry.query.count(),
    }
    if getattr(g, 'app_mode', 'college') == 'school':
        stats['subjects'] = Subject.query.count()
    else:
        stats['subjects'] = Course.query.count()

    today = datetime.now(timezone.utc).date()
    metrics_to_update = [
        ('total_students', stats['total_students']),
        ('total_teachers', stats['teachers']),
        ('total_subjects', stats['subjects']),
        ('classes_scheduled', stats['classes_scheduled'])
    ]

    for metric_key, current_value in metrics_to_update:
        existing_metric = SystemMetric.query.filter_by(key=metric_key, date=today).first()
        if existing_metric:
            existing_metric.value = current_value
        else:
            db.session.add(SystemMetric(key=metric_key, value=current_value, date=today))

    db.session.commit()

    stats['students_growth'] = calculate_growth('total_students', stats['total_students'])
    stats['teachers_growth'] = calculate_growth('total_teachers', stats['teachers'])
    stats['subjects_growth'] = calculate_growth('total_subjects', stats['subjects'])
    stats['scheduled_growth'] = calculate_growth('classes_scheduled', stats['classes_scheduled'])

    recent_activities = ActivityLog.query.order_by(ActivityLog.timestamp.desc()).limit(5).all()
    performance = {
        'accuracy': AppConfig.query.filter_by(key='last_schedule_accuracy').first(),
        'gen_time': AppConfig.query.filter_by(key='last_generation_time').first(),
    }
    performance['accuracy'] = float(performance['accuracy'].value) if performance['accuracy'] else 0
    performance['gen_time'] = float(performance['gen_time'].value) if performance['gen_time'] else 0
    performance['uptime'] = 99.9

    return render_template('dashboard.html', stats=stats, activities=recent_activities, performance=performance)


@main_bp.route('/teacher-dashboard')
@role_required('teacher')
def teacher_dashboard():
    return redirect(url_for('attendance.attendance_page'))


@main_bp.route('/student-dashboard')
@role_required('student')
def student_dashboard():
    """Student dashboard with class schedule and academic info"""
    student = User.query.get(session['user_id']).student
    if not student:
        flash('Student profile not found.', 'error')
        return redirect(url_for('main.login'))

    student_exams = get_student_visible_exams(student)
    upcoming_exams = [exam for exam in student_exams if exam.date >= datetime.now()]
    next_exam = upcoming_exams[0] if upcoming_exams else None
    section_entries = TimetableEntry.query.filter_by(section_id=student.section_id).all() if student.section else []

    stats = {
        'total_students': len(student.section.students) if student.section else 0,
        'teachers': User.query.filter_by(role='teacher').count(),
        'classes_scheduled': len(section_entries),
        'upcoming_exams': len(upcoming_exams),
    }
    if getattr(g, 'app_mode', 'college') == 'school':
        stats['subjects'] = len({entry.subject_id for entry in section_entries if entry.subject_id})
    else:
        stats['subjects'] = len({entry.course_id for entry in section_entries if entry.course_id})

    stats['total_students_growth'] = 0
    stats['teachers_growth'] = 0
    stats['classes_scheduled_growth'] = 0
    stats['subjects_growth'] = 0

    student_context = {
        'full_name': student.full_name,
        'section_name': student.section.name if student.section else 'Not assigned',
        'department_name': student.section.department.name if student.section and student.section.department else '',
        'next_exam': next_exam,
        'upcoming_exams': upcoming_exams[:5]
    }

    return render_template('dashboard.html', stats=stats, student_context=student_context)


@main_bp.route('/dashboard')
@login_required
def dashboard():
    """Redirects authenticated users to their role-specific dashboard"""
    role = session.get('role')
    if role == 'admin':
        return redirect(url_for('main.admin_dashboard'))
    elif role == 'teacher':
        return redirect(url_for('attendance.attendance_page'))
    elif role == 'student':
        return redirect(url_for('main.student_dashboard'))
    session.clear()
    return redirect(url_for('main.login'))


@main_bp.route('/api/dashboard-stats')
@role_required('admin')
def get_dashboard_stats():
    """Admin-only API endpoint for real-time dashboard statistics"""
    try:
        stats = {
            'teachers': User.query.filter_by(role='teacher').count(),
            'total_students': User.query.filter_by(role='student').count(),
            'classes_scheduled': TimetableEntry.query.count(),
        }
        if getattr(g, 'app_mode', 'college') == 'school':
            stats['subjects'] = Subject.query.count()
        else:
            stats['subjects'] = Course.query.count()

        stats['students_growth'] = calculate_growth('total_students', stats['total_students']) or 0
        stats['teachers_growth'] = calculate_growth('total_teachers', stats['teachers']) or 0
        stats['subjects_growth'] = calculate_growth('total_subjects', stats['subjects']) or 0
        stats['scheduled_growth'] = calculate_growth('classes_scheduled', stats['classes_scheduled']) or 0

        accuracy_config = AppConfig.query.filter_by(key='last_schedule_accuracy').first()
        gen_time_config = AppConfig.query.filter_by(key='last_generation_time').first()

        performance = {
            'accuracy': float(accuracy_config.value) if accuracy_config else 95.0,
            'gen_time': float(gen_time_config.value) if gen_time_config else 2.5,
            'uptime': 99.9
        }

        return jsonify({
            'success': True,
            'stats': stats,
            'performance': performance,
            'timestamp': datetime.now(timezone.utc).isoformat()
        })
    except Exception as e:
        current_app.logger.error(f"Dashboard stats error: {e}")
        return jsonify({
            'success': False,
            'error': 'Failed to load dashboard statistics.'
        }), 500