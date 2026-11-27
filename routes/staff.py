from flask import Blueprint, jsonify, request, session, render_template, g, current_app
from sqlalchemy import exc

from extensions import db
from models import User, Teacher, Subject, Course, SecurityAuditLog
from utils import generate_random_password, log_activity, validate_json_request
from security import role_required, get_client_ip

staff_bp = Blueprint('staff', __name__, url_prefix='/staff')


@staff_bp.route('/')
@role_required('admin')
def manage_staff():
    return render_template('staff.html')


@staff_bp.route('/api/all_subjects', methods=['GET'])
@role_required('admin')
def get_all_subjects_for_staff():
    if getattr(g, 'app_mode', 'college') == 'school':
        subjects = Subject.query.order_by(Subject.name).all()
        subjects_list = [{"id": s.id, "name": s.name, "code": s.code, "type": "subject"} for s in subjects]
    else:
        courses = Course.query.order_by(Course.name).all()
        subjects_list = [{"id": c.id, "name": c.name, "code": c.code, "type": "course"} for c in courses]

    return jsonify({"subjects": subjects_list})


@staff_bp.route('/api', methods=['GET', 'POST'])
@staff_bp.route('/api/<int:teacher_id>', methods=['PUT', 'DELETE'])
@role_required('admin')
def handle_staff(teacher_id=None):
    actor = User.query.get(session['user_id'])
    app_mode = getattr(g, 'app_mode', 'college')

    try:
        if request.method == 'GET':
            teachers = Teacher.query.options(
                db.joinedload(Teacher.user),
                db.joinedload(Teacher.subjects),
                db.joinedload(Teacher.courses)
            ).all()

            teacher_list = []
            for t in teachers:
                subjects = [{"id": s.id, "name": s.name} for s in t.subjects]
                courses = [{"id": c.id, "name": c.name} for c in t.courses]
                teacher_list.append({
                    "id": t.id,
                    "full_name": t.full_name,
                    "email": t.user.email,
                    "username": t.user.username,
                    "max_weekly_hours": t.max_weekly_hours,
                    "subjects": subjects + courses
                })
            return jsonify({"teachers": teacher_list})

        if request.method in ['POST', 'PUT']:
            data, error_response, status_code = validate_json_request()
            if error_response:
                return error_response, status_code

        if request.method == 'POST':
            username = (data.get('username') or '').strip()
            email = (data.get('email') or '').strip()
            full_name = (data.get('full_name') or '').strip()

            if not username or not email or not full_name:
                return jsonify({"message": "Full name, username, and email are required."}), 400
            if User.query.filter_by(username=username).first():
                return jsonify({"message": "Username already exists."}), 409
            if User.query.filter_by(email=email).first():
                return jsonify({"message": "Email already exists."}), 409

            generated_password = generate_random_password()
            new_user = User(username=username, email=email, role='teacher')
            new_user.set_password(generated_password)
            db.session.add(new_user)
            db.session.flush()

            new_teacher = Teacher(
                full_name=full_name,
                max_weekly_hours=int(data.get('max_weekly_hours', 20)),
                user_id=new_user.id
            )
            db.session.add(new_teacher)
            db.session.flush()

            if app_mode == 'school':
                new_teacher.subjects = Subject.query.filter(Subject.id.in_(data.get('subject_ids', []))).all()
            else:
                new_teacher.courses = Course.query.filter(Course.id.in_(data.get('subject_ids', []))).all()

            db.session.commit()
            log_activity('info', f"Teacher '{full_name}' created.")
            SecurityAuditLog.log_event('STAFF_CREATED', f"Created teacher '{full_name}' ({username})", actor, get_client_ip())
            return jsonify({"message": "Teacher created successfully!"})

        teacher = Teacher.query.get_or_404(teacher_id)

        if request.method == 'PUT':
            user = teacher.user
            username = (data.get('username') or '').strip()
            email = (data.get('email') or '').strip()
            if user.username != username and User.query.filter_by(username=username).first():
                return jsonify({"message": "Username already exists."}), 409
            if user.email != email and User.query.filter_by(email=email).first():
                return jsonify({"message": "Email already exists."}), 409

            user.username = username
            user.email = email
            teacher.full_name = (data.get('full_name') or teacher.full_name).strip()
            teacher.max_weekly_hours = int(data.get('max_weekly_hours', teacher.max_weekly_hours))

            if app_mode == 'school':
                teacher.subjects = Subject.query.filter(Subject.id.in_(data.get('subject_ids', []))).all()
                teacher.courses = []
            else:
                teacher.courses = Course.query.filter(Course.id.in_(data.get('subject_ids', []))).all()
                teacher.subjects = []

            db.session.commit()
            log_activity('info', f"Teacher '{teacher.full_name}' updated.")
            SecurityAuditLog.log_event('STAFF_UPDATED', f"Updated teacher '{teacher.full_name}'", actor, get_client_ip())
            return jsonify({"message": "Teacher updated successfully!"})

        if request.method == 'DELETE':
            teacher_name = teacher.full_name
            user_to_delete = teacher.user
            db.session.delete(teacher)
            db.session.delete(user_to_delete)
            db.session.commit()
            log_activity('warning', f"Teacher '{teacher_name}' deleted.")
            SecurityAuditLog.log_event('STAFF_DELETED', f"Deleted teacher '{teacher_name}'", actor, get_client_ip(), 'WARNING')
            return jsonify({"message": "Teacher deleted successfully!"})

    except exc.IntegrityError:
        db.session.rollback()
        return jsonify({"message": "Database integrity error occurred."}), 400
    except Exception as e:
        db.session.rollback()
        current_app.logger.error(f"Staff route error: {e}")
        return jsonify({"message": "An unexpected server error occurred."}), 500