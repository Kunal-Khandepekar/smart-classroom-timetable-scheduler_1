import json
import os
import requests
from datetime import datetime, timedelta, timezone
from flask import (
    Blueprint, jsonify, request, session, redirect,
    url_for, render_template, current_app, make_response
)
from sqlalchemy.orm import joinedload
from sqlalchemy import exc

from extensions import db
from models import (
    Exam, ExamSeating, Student, Classroom, Subject,
    Course, StudentSection, User, SecurityAuditLog
)
from utils import log_activity, validate_json_request
from security import login_required, role_required, get_client_ip

exams_bp = Blueprint('exams', __name__, url_prefix='/exams')

ALLOWED_EXAM_TYPES = {'final', 'midterm', 'quiz'}


def _normalize_dt(dt: datetime) -> datetime:
    """Normalize datetime to naive UTC so SQLite roundtrips preserve exact HMAC strings."""
    if dt.tzinfo is not None:
        return dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def get_exam_section_label(exam_name):
    exam_name = (exam_name or '').strip()
    if not exam_name:
        return None

    section_names = [
        name for (name,) in db.session.query(StudentSection.name)
        .filter(StudentSection.name.isnot(None))
        .all()
    ]

    section_part = exam_name.split(' - ')[0].strip().lower()
    for section_name in sorted(section_names, key=len, reverse=True):
        lowered_section = section_name.lower().strip()
        if section_part == lowered_section:
            return lowered_section

    return None


def get_student_visible_exams(student):
    """Return exams relevant to the logged-in student."""
    if not student:
        return []

    section = student.section
    section_name = section.name.lower() if section else None

    seating_exam_ids = [
        exam_id for (exam_id,) in db.session.query(ExamSeating.exam_id)
        .filter_by(student_id=student.id)
        .distinct()
        .all()
    ]
    if seating_exam_ids:
        return Exam.query.options(
            joinedload(Exam.subject),
            joinedload(Exam.course)
        ).filter(Exam.id.in_(seating_exam_ids)).order_by(Exam.date.asc()).all()

    visible = []
    for exam in Exam.query.options(joinedload(Exam.subject), joinedload(Exam.course)).order_by(Exam.date.asc()).all():
        if section_name and get_exam_section_label(exam.name) == section_name:
            visible.append(exam)
    return visible


@exams_bp.route('/')
@role_required('admin', 'student')
def manage_exams():
    """Render the exam management page."""
    return render_template('exams.html')


@exams_bp.route('/api/exams', methods=['GET', 'POST'])
@exams_bp.route('/api/exams/<int:exam_id>', methods=['PUT', 'DELETE'])
@login_required
def handle_exams(exam_id=None):
    """Handle exam CRUD operations with RBAC, HMAC signing, and tamper detection."""
    actor = User.query.get(session['user_id'])
    secret_key = current_app.config['INTEGRITY_SECRET']

    try:
        if request.method == 'GET':
            if session.get('role') == 'student':
                student = Student.query.options(
                    joinedload(Student.section).joinedload(StudentSection.grade)
                ).filter_by(user_id=session['user_id']).first()
                exams = get_student_visible_exams(student)
            else:
                exams = Exam.query.options(
                    joinedload(Exam.subject),
                    joinedload(Exam.course)
                ).all()

            exams_data = []
            tampered_exams = []

            for exam in exams:
                # Verify HMAC signature if present
                is_signed = bool(exam.integrity_hmac)
                is_valid = exam.verify_integrity(secret_key) if is_signed else True
                if is_signed and not is_valid:
                    tampered_exams.append(exam.id)

                exams_data.append({
                    'id': exam.id,
                    'name': exam.name,
                    'date': exam.date.isoformat(),
                    'duration': exam.duration,
                    'type': exam.type,
                    'subject_name': exam.subject.name if exam.subject else exam.course.name if exam.course else 'N/A',
                    'subject_code': exam.subject.code if exam.subject else exam.course.code if exam.course else 'N/A',
                    'integrity_verified': is_valid if is_signed else None
                })

            if tampered_exams:
                SecurityAuditLog.log_event(
                    action='EXAM_TAMPER_DETECTED',
                    details=f"HMAC verification failed for Exam IDs: {tampered_exams}",
                    user=actor,
                    ip_address=get_client_ip(),
                    severity='CRITICAL'
                )

            return jsonify({"exams": exams_data})

        # Write operations require Admin role
        if session.get('role') != 'admin':
            SecurityAuditLog.log_event(
                action='RBAC_ACCESS_DENIED',
                details=f"Non-admin user attempted {request.method} on /exams/api/exams",
                user=actor,
                ip_address=get_client_ip(),
                severity='WARNING'
            )
            return jsonify({"message": "Access denied"}), 403

        if request.method in ['POST', 'PUT']:
            data, error_response, status_code = validate_json_request()
            if error_response:
                return error_response, status_code

            name = (data.get('name') or '').strip()
            if not name or len(name) > 100:
                return jsonify({"message": "Exam name is required (max 100 characters)."}), 400

            exam_type = (data.get('type') or 'final').lower()
            if exam_type not in ALLOWED_EXAM_TYPES:
                return jsonify({"message": "Invalid exam type."}), 400

            try:
                duration = int(data.get('duration', 180))
                if not (15 <= duration <= 600):
                    return jsonify({"message": "Duration must be between 15 and 600 minutes."}), 400
            except (TypeError, ValueError):
                return jsonify({"message": "Invalid duration value."}), 400

        if request.method == 'POST':
            exam_date = _normalize_dt(datetime.fromisoformat(data['date'].replace('Z', '+00:00')))

            new_exam = Exam(
                name=name,
                date=exam_date,
                duration=duration,
                type=exam_type,
                subject_id=data.get('subject_id'),
                course_id=data.get('course_id')
            )
            new_exam.sign(secret_key)

            db.session.add(new_exam)
            db.session.commit()

            log_activity('info', f"Exam '{name}' created.")
            SecurityAuditLog.log_event(
                action='EXAM_CREATED',
                details=f"Created & signed exam '{name}' (ID: {new_exam.id})",
                user=actor,
                ip_address=get_client_ip(),
                severity='INFO'
            )
            return jsonify({"message": "Exam created and cryptographically signed!"})

        elif request.method == 'PUT':
            exam = Exam.query.get_or_404(exam_id)
            exam.name = name
            exam.date = _normalize_dt(datetime.fromisoformat(data['date'].replace('Z', '+00:00')))
            exam.duration = duration
            exam.type = exam_type
            exam.subject_id = data.get('subject_id')
            exam.course_id = data.get('course_id')
            exam.sign(secret_key)

            db.session.commit()

            log_activity('info', f"Exam '{exam.name}' updated.")
            SecurityAuditLog.log_event(
                action='EXAM_UPDATED',
                details=f"Updated & re-signed exam '{exam.name}' (ID: {exam.id})",
                user=actor,
                ip_address=get_client_ip(),
                severity='INFO'
            )
            return jsonify({"message": "Exam updated and re-signed!"})

        elif request.method == 'DELETE':
            exam = Exam.query.get_or_404(exam_id)
            exam_name = exam.name

            ExamSeating.query.filter_by(exam_id=exam_id).delete()
            db.session.delete(exam)
            db.session.commit()

            log_activity('warning', f"Exam '{exam_name}' deleted.")
            SecurityAuditLog.log_event(
                action='EXAM_DELETED',
                details=f"Deleted exam '{exam_name}' (ID: {exam_id})",
                user=actor,
                ip_address=get_client_ip(),
                severity='WARNING'
            )
            return jsonify({"message": "Exam deleted successfully!"})

    except exc.IntegrityError:
        db.session.rollback()
        return jsonify({"message": "Database integrity error occurred."}), 400
    except ValueError:
        db.session.rollback()
        return jsonify({"message": "Invalid date or input format provided."}), 400
    except Exception as e:
        db.session.rollback()
        current_app.logger.error(f"Exam CRUD error: {e}")
        return jsonify({"message": "An unexpected server error occurred."}), 500


@exams_bp.route('/api/verify-integrity', methods=['GET'])
@role_required('admin')
def verify_exam_integrity():
    """Cryptographic integrity audit endpoint for Exam records (MTech demo feature)."""
    secret_key = current_app.config['INTEGRITY_SECRET']
    exams = Exam.query.all()

    report = []
    tampered_count = 0
    for exam in exams:
        if not exam.integrity_hmac:
            status = 'UNSIGNED'
        elif exam.verify_integrity(secret_key):
            status = 'VALID'
        else:
            status = 'TAMPERED'
            tampered_count += 1

        report.append({
            'id': exam.id,
            'name': exam.name,
            'status': status
        })

    if tampered_count > 0:
        actor = User.query.get(session['user_id'])
        SecurityAuditLog.log_event(
            action='EXAM_INTEGRITY_AUDIT_FAILED',
            details=f"Integrity check detected {tampered_count} tampered exam record(s)",
            user=actor,
            ip_address=get_client_ip(),
            severity='CRITICAL'
        )

    return jsonify({
        'status': 'COMPROMISED' if tampered_count > 0 else 'VERIFIED',
        'total_checked': len(exams),
        'tampered_count': tampered_count,
        'records': report
    })


@exams_bp.route('/api/generate_schedule', methods=['POST'])
@role_required('admin')
def generate_exam_schedule():
    """Generate exam schedule and seating plan, then cryptographically sign updated exams."""
    actor = User.query.get(session['user_id'])
    secret_key = current_app.config['INTEGRITY_SECRET']

    try:
        data, error_response, status_code = validate_json_request()
        if error_response:
            return error_response, status_code

        exam_ids = data.get('exam_ids', [])
        if not exam_ids or not isinstance(exam_ids, list):
            return jsonify({"message": "No exams selected for scheduling."}), 400

        exams = Exam.query.filter(Exam.id.in_(exam_ids)).options(
            joinedload(Exam.subject),
            joinedload(Exam.course)
        ).all()

        if not exams:
            return jsonify({"message": "No valid exams found."}), 400

        students = Student.query.options(
            joinedload(Student.user),
            joinedload(Student.section)
        ).all()

        classrooms = Classroom.query.all()

        if not os.getenv('GEMINI_API_KEY'):
            schedule_data = generate_local_exam_schedule(exams, students, classrooms)
            for exam in exams:
                exam.date = _normalize_dt(exam.date)
                exam.sign(secret_key)
            db.session.commit()

            log_activity('info', f"Local exam schedule generated for {len(exams)} exams.")
            SecurityAuditLog.log_event(
                action='EXAM_SCHEDULE_GENERATED',
                details=f"Generated & signed schedule for {len(exams)} exams (local solver)",
                user=actor,
                ip_address=get_client_ip(),
                severity='INFO'
            )
            return jsonify({
                "message": "Exam schedule generated and signed successfully.",
                "schedule": schedule_data.get('exam_schedule', []),
                "changes": schedule_data.get('explanation_of_changes', [])
            })

        prompt = generate_exam_schedule_prompt(exams, students, classrooms)
        schedule_data = call_gemini_api(prompt)

        if schedule_data and 'exam_schedule' in schedule_data:
            for schedule_item in schedule_data['exam_schedule']:
                exam = next((e for e in exams if e.name == schedule_item['subject_id']), None)
                if exam:
                    exam.date = _normalize_dt(datetime.fromisoformat(schedule_item['date']))
                    exam.duration = schedule_item.get('duration', 180)
                    exam.sign(secret_key)

            if 'seating_plan' in schedule_data:
                for seating_item in schedule_data['seating_plan']:
                    exam = next((e for e in exams if e.name == seating_item['exam_id'].split('-')[0]), None)
                    if exam:
                        ExamSeating.query.filter_by(exam_id=exam.id).delete()

                        for row_idx, row in enumerate(seating_item['map']):
                            for col_idx, student_id in enumerate(row):
                                if student_id:
                                    classroom = next((c for c in classrooms if c.room_id == seating_item['room_id']), None)
                                    if classroom:
                                        seating = ExamSeating(
                                            exam_id=exam.id,
                                            student_id=student_id,
                                            classroom_id=classroom.id,
                                            seat_number=f"{row_idx + 1}-{col_idx + 1}"
                                        )
                                        db.session.add(seating)

            db.session.commit()

            log_activity('info', f"Exam schedule generated for {len(exams)} exams.")
            SecurityAuditLog.log_event(
                action='EXAM_SCHEDULE_GENERATED',
                details=f"Generated & signed AI exam schedule for {len(exams)} exams",
                user=actor,
                ip_address=get_client_ip(),
                severity='INFO'
            )
            return jsonify({
                "message": "Exam schedule generated and signed successfully!",
                "schedule": schedule_data.get('exam_schedule', []),
                "changes": schedule_data.get('explanation_of_changes', [])
            })
        else:
            raise ValueError("Invalid response from Gemini API")

    except ValueError as ve:
        db.session.rollback()
        return jsonify({"message": str(ve)}), 400
    except Exception as e:
        db.session.rollback()
        current_app.logger.error(f"Exam schedule generation failed: {e}")
        log_activity('error', 'Exam schedule generation failed.')
        return jsonify({"message": "Failed to generate exam schedule."}), 500


def generate_local_exam_schedule(exams, students, classrooms):
    """Generate a deterministic schedule and seating plan without an external AI key."""
    if not classrooms:
        raise ValueError("No classrooms available for exam scheduling.")

    start_date = datetime.now().replace(hour=10, minute=0, second=0, microsecond=0) + timedelta(days=1)
    schedule = []
    seating_plan = []

    for exam_index, exam in enumerate(sorted(exams, key=lambda item: item.id)):
        exam.date = start_date + timedelta(days=exam_index)
        exam.duration = exam.duration or 180

        relevant_students = students_for_exam(exam, students)
        if not relevant_students:
            relevant_students = students

        ExamSeating.query.filter_by(exam_id=exam.id).delete()

        remaining_students = list(relevant_students)
        assigned_rooms = []

        for classroom in sorted(classrooms, key=lambda room: room.room_id):
            if not remaining_students:
                break

            assigned_rooms.append(classroom.room_id)
            room_map = []
            seats_in_room = min(classroom.capacity, len(remaining_students))
            columns = 5
            rows = max(1, (seats_in_room + columns - 1) // columns)

            for row_idx in range(rows):
                row = []
                for col_idx in range(columns):
                    if remaining_students and len(row) + (row_idx * columns) < seats_in_room:
                        student = remaining_students.pop(0)
                        seat_number = f"{row_idx + 1}-{col_idx + 1}"
                        db.session.add(ExamSeating(
                            exam_id=exam.id,
                            student_id=student.id,
                            classroom_id=classroom.id,
                            seat_number=seat_number
                        ))
                        row.append(student.id)
                    else:
                        row.append(None)
                room_map.append(row)

            seating_plan.append({
                "exam_id": exam.id,
                "room_id": classroom.room_id,
                "map": room_map
            })

        schedule.append({
            "exam_id": exam.id,
            "exam_name": exam.name,
            "date": exam.date.isoformat(),
            "duration": exam.duration,
            "rooms_assigned": assigned_rooms
        })

    return {
        "exam_schedule": schedule,
        "seating_plan": seating_plan,
        "explanation_of_changes": [
            "Generated locally because GEMINI_API_KEY is not configured.",
            "Scheduled one exam per day at 10:00 AM and assigned students by classroom capacity."
        ]
    }


def students_for_exam(exam, students):
    """Best-effort class-wise student selection from the current schema."""
    matching_students = []
    course_department_id = exam.course.department_id if exam.course else None

    for student in students:
        section = student.section
        if not section:
            continue

        if course_department_id and section.department_id != course_department_id:
            continue

        if section.name.lower() in exam.name.lower():
            matching_students.append(student)

    if matching_students:
        return matching_students

    if course_department_id:
        return [
            student for student in students
            if student.section and student.section.department_id == course_department_id
        ]

    return students


def generate_exam_schedule_prompt(exams, students, classrooms):
    """Generate prompt for Gemini API to create exam schedule."""
    exams_data = []
    for exam in exams:
        exams_data.append({
            'id': exam.id,
            'name': exam.name,
            'duration': exam.duration,
            'type': exam.type,
            'subject': exam.subject.name if exam.subject else exam.course.name if exam.course else 'N/A',
            'subject_code': exam.subject.code if exam.subject else exam.course.code if exam.course else 'N/A'
        })

    students_data = []
    for student in students:
        students_data.append({
            'id': student.id,
            'name': student.full_name,
            'section': student.section.name if student.section else 'N/A',
            'friends': []
        })

    classrooms_data = []
    for classroom in classrooms:
        classrooms_data.append({
            'id': classroom.id,
            'room_id': classroom.room_id,
            'capacity': classroom.capacity,
            'features': classroom.features or []
        })

    return f"""
You are an expert exam logistics coordinator for an Indian educational institution. Generate an optimal exam schedule and seating plan based on the following data:

EXAMS TO SCHEDULE ({len(exams_data)}):
{json.dumps(exams_data, indent=2)}

STUDENTS ({len(students_data)}):
{json.dumps(students_data, indent=2)}

AVAILABLE CLASSROOMS ({len(classrooms_data)}):
{json.dumps(classrooms_data, indent=2)}

REQUIREMENTS:
1. No student can have two exams at the same time
2. Spread exams out, aiming for maximum one exam per day per student
3. Classroom capacity cannot be exceeded
4. In seating plans, ensure no two students listed as 'friends' are seated adjacent (front, back, left, right)
5. Consider exam duration and type (final, midterm, quiz)
6. Optimize for minimal conflicts and maximum efficiency

OUTPUT FORMAT (JSON):
{{
    "exam_schedule": [
        {{
            "date": "2024-03-15",
            "time": "09:00-12:00",
            "subject_id": "Math-10",
            "duration": 180,
            "rooms_assigned": ["R201", "R202"]
        }}
    ],
    "seating_plan": [
        {{
            "exam_id": "Math-10-2024-03-15",
            "room_id": "R201",
            "map": [
                ["S001", "S015", "S023"],
                ["S002", null, "S045"],
                [null, "S067", "S089"]
            ]
        }}
    ],
    "explanation_of_changes": [
        "Scheduled Math exam for Class 10 on March 15th to avoid conflicts",
        "Assigned classrooms R201 and R202 based on student count"
    ]
}}

Return ONLY the JSON object, no additional text.
"""


def call_gemini_api(prompt, max_retries=3):
    """Call Gemini API to generate exam schedule with retry logic for rate limits."""
    import time

    api_key = os.getenv('GEMINI_API_KEY')
    if not api_key:
        raise ValueError("GEMINI_API_KEY not found in environment variables")

    url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent?key={api_key}"
    headers = {'Content-Type': 'application/json'}
    data = {"contents": [{"parts": [{"text": prompt}]}]}

    for attempt in range(max_retries):
        try:
            response = requests.post(url, headers=headers, json=data, timeout=60)

            if response.status_code == 429:
                if attempt < max_retries - 1:
                    wait_time = (2 ** attempt) * 5
                    log_activity('warning', f'Rate limit hit, retrying in {wait_time} seconds (attempt {attempt + 1}/{max_retries})')
                    time.sleep(wait_time)
                    continue
                else:
                    raise ValueError("Rate limit exceeded. Please wait a few minutes before trying again.")

            response.raise_for_status()
            result = response.json()

            if 'candidates' in result and len(result['candidates']) > 0:
                content = result['candidates'][0]['content']['parts'][0]['text'].strip()
                if content.startswith('```json'):
                    content = content[7:]
                if content.endswith('```'):
                    content = content[:-3]

                return json.loads(content)
            else:
                raise ValueError("No valid response from Gemini API")

        except requests.exceptions.RequestException as e:
            if attempt < max_retries - 1:
                wait_time = (2 ** attempt) * 2
                log_activity('warning', f'Network error, retrying in {wait_time} seconds: {e}')
                time.sleep(wait_time)
                continue
            else:
                current_app.logger.error(f'Gemini API call failed after {max_retries} attempts: {e}')
                raise ValueError("External AI scheduling service unavailable.")
        except Exception as e:
            current_app.logger.error(f'Gemini API call failed: {e}')
            raise ValueError("Failed to parse schedule response.")


@exams_bp.route('/api/seating/<int:exam_id>')
@login_required
def get_seating_plan(exam_id):
    """Get seating plan with IDOR protection (students only see their own seat)."""
    try:
        exam = Exam.query.get_or_404(exam_id)
        role = session.get('role')
        actor = User.query.get(session['user_id'])

        if role == 'student':
            student = actor.student if actor else None
            visible_exams = get_student_visible_exams(student)
            if not student or all(e.id != exam.id for e in visible_exams):
                SecurityAuditLog.log_event(
                    action='IDOR_ATTEMPT_BLOCKED',
                    details=f"Student '{actor.username if actor else 'unknown'}' attempted to access seating for Exam ID {exam_id}",
                    user=actor,
                    ip_address=get_client_ip(),
                    severity='WARNING'
                )
                return jsonify({"message": "Access denied: you are not registered for this exam."}), 403

            # Return ONLY this student's own seat assignment (privacy + IDOR mitigation)
            seating_plans = ExamSeating.query.filter_by(
                exam_id=exam_id,
                student_id=student.id
            ).options(
                joinedload(ExamSeating.student),
                joinedload(ExamSeating.classroom)
            ).all()
        else:
            seating_plans = ExamSeating.query.filter_by(exam_id=exam_id).options(
                joinedload(ExamSeating.student),
                joinedload(ExamSeating.classroom)
            ).all()

        classrooms = {}
        for seating in seating_plans:
            room_id = seating.classroom.room_id
            if room_id not in classrooms:
                classrooms[room_id] = {
                    'room_id': room_id,
                    'capacity': seating.classroom.capacity,
                    'seats': {}
                }

            row, col = seating.seat_number.split('-')
            classrooms[room_id]['seats'][f"{row}-{col}"] = {
                'student_id': seating.student_id,
                'student_name': seating.student.full_name,
                'seat_number': seating.seat_number
            }

        return jsonify({
            "exam_name": exam.name,
            "exam_date": exam.date.isoformat(),
            "classrooms": classrooms
        })

    except Exception as e:
        current_app.logger.error(f"Error fetching seating plan: {e}")
        return jsonify({"message": "Error fetching seating plan."}), 500


@exams_bp.route('/api/export/<int:exam_id>')
@role_required('admin')
def export_exam_schedule(exam_id):
    """Export single exam schedule and seating plan as PDF."""
    exam = Exam.query.options(
        joinedload(Exam.subject),
        joinedload(Exam.course),
        joinedload(Exam.seating_plans).joinedload(ExamSeating.student),
        joinedload(Exam.seating_plans).joinedload(ExamSeating.classroom)
    ).get_or_404(exam_id)

    pdf_bytes = build_exam_pdf([exam])
    response = make_response(pdf_bytes)
    response.headers['Content-Type'] = 'application/pdf'
    response.headers['Content-Disposition'] = f'attachment; filename=exam-{exam_id}.pdf'
    return response


@exams_bp.route('/api/export')
@role_required('admin')
def export_all_exams():
    """Export all exams and seating summaries as a PDF."""
    try:
        exams = Exam.query.options(
            joinedload(Exam.subject),
            joinedload(Exam.course),
            joinedload(Exam.seating_plans).joinedload(ExamSeating.student),
            joinedload(Exam.seating_plans).joinedload(ExamSeating.classroom)
        ).order_by(Exam.date, Exam.id).all()

        pdf_bytes = build_exam_pdf(exams)
        response = make_response(pdf_bytes)
        response.headers['Content-Type'] = 'application/pdf'
        response.headers['Content-Disposition'] = 'attachment; filename=exam-schedule.pdf'
        return response
    except Exception as e:
        current_app.logger.error(f"Failed to export exams: {e}")
        return jsonify({"message": "Failed to export exams."}), 500


def build_exam_pdf(exams):
    """Build a dependency-free PDF for exam schedules."""

    def pdf_text(value):
        value = str(value or "")
        value = value.encode('latin-1', 'replace').decode('latin-1')
        return value.replace('\\', '\\\\').replace('(', '\\(').replace(')', '\\)')

    def text_cmd(x, y, text, size=9):
        return f"BT /F1 {size} Tf {x:.1f} {y:.1f} Td ({pdf_text(text)}) Tj ET\n"

    def line_cmd(x1, y1, x2, y2):
        return f"{x1:.1f} {y1:.1f} m {x2:.1f} {y2:.1f} l S\n"

    def rect_cmd(x, y, w, h):
        return f"{x:.1f} {y:.1f} {w:.1f} {h:.1f} re S\n"

    def fill_rect_cmd(x, y, w, h, color):
        r, g, b = color
        return f"{r:.3f} {g:.3f} {b:.3f} rg\n{x:.1f} {y:.1f} {w:.1f} {h:.1f} re f\n0 0 0 rg\n"

    def clip(value, max_chars):
        value = str(value or "")
        return value if len(value) <= max_chars else value[:max_chars - 3] + "..."

    def exam_subject(exam):
        return exam.subject.name if exam.subject else exam.course.name if exam.course else "N/A"

    page_width = 842
    page_height = 595
    margin = 34
    pages = []

    if not exams:
        exams = []

    def add_exam_page(exam, seating_rows, page_number, total_pages):
        commands = []
        commands.append("0.965 0.975 1 rg\n")
        commands.append(f"0 0 {page_width} {page_height} re f\n")
        commands.append("0 0 0 RG\n0 0 0 rg\n")
        commands.append(fill_rect_cmd(margin, 520, page_width - (margin * 2), 44, (0.231, 0.322, 0.627)))
        commands.append("1 1 1 rg\n")
        commands.append(text_cmd(margin + 18, 547, "Exam Schedule", 20))
        commands.append(text_cmd(page_width - 150, 542, f"Page {page_number}/{total_pages}", 9))
        commands.append("0 0 0 rg\n")

        if not exam:
            commands.append(text_cmd(margin + 18, 480, "No exams available.", 14))
            return "".join(commands)

        date_text = exam.date.strftime("%d %b %Y, %I:%M %p") if exam.date else "Not scheduled"
        commands.append(text_cmd(margin + 18, 492, clip(exam.name, 72), 15))
        commands.append(text_cmd(margin + 18, 468, f"Subject/Course: {clip(exam_subject(exam), 55)}", 10))
        commands.append(text_cmd(margin + 18, 450, f"Date & Time: {date_text}", 10))
        commands.append(text_cmd(margin + 18, 432, f"Duration: {exam.duration} minutes    Type: {exam.type.title()}", 10))

        table_x = margin + 18
        table_y = 390
        table_w = page_width - (margin * 2) - 36
        row_h = 22
        commands.append(fill_rect_cmd(table_x, table_y, table_w, row_h, (0.890, 0.910, 0.965)))
        commands.append("0.68 0.72 0.82 RG\n")
        commands.append(rect_cmd(table_x, table_y - (row_h * max(len(seating_rows), 1)), table_w, row_h * (max(len(seating_rows), 1) + 1)))
        commands.append(text_cmd(table_x + 12, table_y + 9, "Room", 10))
        commands.append(text_cmd(table_x + 90, table_y + 9, "Seat", 10))
        commands.append(text_cmd(table_x + 160, table_y + 9, "Student", 10))
        commands.append(text_cmd(table_x + 380, table_y + 9, "Class / Section", 10))
        commands.append(text_cmd(table_x + 560, table_y + 9, "Subject", 10))

        if seating_rows:
            for index, row in enumerate(seating_rows, start=1):
                y = table_y - (index * row_h)
                if index % 2 == 0:
                    commands.append(fill_rect_cmd(table_x, y, table_w, row_h, (0.985, 0.988, 1)))
                commands.append(line_cmd(table_x, y, table_x + table_w, y))
                commands.append(text_cmd(table_x + 12, y + 7, row["room"], 8))
                commands.append(text_cmd(table_x + 90, y + 7, row["seat"], 8))
                commands.append(text_cmd(table_x + 160, y + 7, clip(row["student"], 32), 8))
                commands.append(text_cmd(table_x + 380, y + 7, clip(row["section"], 25), 8))
                commands.append(text_cmd(table_x + 560, y + 7, clip(row["subject"], 25), 8))
        else:
            commands.append(text_cmd(table_x + 12, table_y - 16, "No seating plan generated yet. Click Generate Schedule first.", 9))

        return "".join(commands)

    if not exams:
        pages.append(add_exam_page(None, [], 1, 1))
    else:
        for exam in exams:
            rows = []
            for seating in sorted(exam.seating_plans, key=lambda item: (
                item.classroom.room_id if item.classroom else "",
                item.seat_number or ""
            )):
                student = seating.student
                section = student.section.name if student and student.section else "N/A"
                rows.append({
                    "room": seating.classroom.room_id if seating.classroom else "Unknown",
                    "seat": seating.seat_number or "-",
                    "student": student.full_name if student else f"Student {seating.student_id}",
                    "section": section,
                    "subject": exam_subject(exam)
                })

            if not rows:
                pages.append(add_exam_page(exam, [], 1, 1))
                continue

            rows_per_page = 15
            chunks = [rows[index:index + rows_per_page] for index in range(0, len(rows), rows_per_page)]
            for page_index, chunk in enumerate(chunks, start=1):
                pages.append(add_exam_page(exam, chunk, page_index, len(chunks)))

    objects = []
    objects.append("<< /Type /Catalog /Pages 2 0 R >>")
    page_objects = []
    content_start_obj = 3 + len(pages)

    for index in range(len(pages)):
        page_obj_num = 3 + index
        content_obj_num = content_start_obj + index
        page_objects.append(page_obj_num)
        objects.append(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {page_width} {page_height}] "
            f"/Resources << /Font << /F1 {content_start_obj + len(pages)} 0 R >> >> "
            f"/Contents {content_obj_num} 0 R >>"
        )

    kids = " ".join(f"{obj_num} 0 R" for obj_num in page_objects)
    objects.insert(1, f"<< /Type /Pages /Kids [{kids}] /Count {len(pages)} >>")

    for page in pages:
        stream = page.encode('latin-1', 'replace')
        objects.append(f"<< /Length {len(stream)} >>\nstream\n{page}endstream")

    objects.append("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")

    pdf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for index, obj in enumerate(objects, start=1):
        offsets.append(len(pdf))
        pdf.extend(f"{index} 0 obj\n{obj}\nendobj\n".encode('latin-1', 'replace'))

    xref_offset = len(pdf)
    pdf.extend(f"xref\n0 {len(objects) + 1}\n".encode('latin-1'))
    pdf.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        pdf.extend(f"{offset:010d} 00000 n \n".encode('latin-1'))
    pdf.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n".encode('latin-1')
    )
    return bytes(pdf)