from flask import Blueprint, render_template, jsonify, session, current_app
from sqlalchemy.orm import joinedload

from extensions import db
from models import Subject, Student, User, SecurityAuditLog
from utils import log_activity, validate_json_request
from security import role_required, get_client_ip

electives_bp = Blueprint('electives', __name__, url_prefix='/electives')


@electives_bp.route('/')
@role_required('admin')
def manage_electives():
    """Manage elective subjects for students."""
    return render_template('electives.html')


@electives_bp.route('/api/status', methods=['GET'])
@role_required('admin')
def handle_elective_status():
    """Admin-only endpoint to inspect student elective enrollments."""
    try:
        electives = Subject.query.filter_by(is_elective=True).all()
        students = Student.query.options(
            joinedload(Student.electives),
            joinedload(Student.section)
        ).all()

        data = {
            'electives': [{'id': e.id, 'name': e.name, 'code': e.code} for e in electives],
            'students': [
                {
                    'id': student.id,
                    'name': student.full_name,
                    'section': student.section.name if student.section else 'No Section',
                    'electives': [{'id': e.id, 'name': e.name} for e in student.electives]
                }
                for student in students
            ]
        }
        return jsonify(data)

    except Exception as e:
        current_app.logger.error(f"Error loading elective status: {e}")
        return jsonify({"error": "Failed to load elective status."}), 500


@electives_bp.route('/api/data', methods=['GET'])
@role_required('admin')
def get_electives_data():
    """Admin-only endpoint to fetch electives and student roster."""
    try:
        electives = Subject.query.filter_by(is_elective=True).all()
        students = Student.query.options(joinedload(Student.section)).all()

        data = {
            'electives': [{'id': e.id, 'name': e.name, 'code': e.code} for e in electives],
            'students': [
                {
                    'id': s.id,
                    'name': s.full_name,
                    'section': s.section.name if s.section else 'No Section'
                }
                for s in students
            ]
        }
        return jsonify(data)

    except Exception as e:
        current_app.logger.error(f"Error loading electives data: {e}")
        return jsonify({"error": "Failed to load electives data."}), 500


@electives_bp.route('/api/assign', methods=['POST'])
@role_required('admin')
def assign_electives():
    """Admin-only endpoint to assign validated elective subjects to a student."""
    actor = User.query.get(session['user_id'])
    data, error_response, status_code = validate_json_request()
    if error_response:
        return error_response, status_code

    try:
        student_id = data.get('student_id')
        elective_ids = data.get('elective_ids', [])

        if not student_id or not isinstance(elective_ids, list):
            return jsonify({"error": "Valid student_id and elective_ids list are required."}), 400

        student = Student.query.get(int(student_id))
        if not student:
            return jsonify({"error": "Student not found."}), 404

        clean_ids = [int(eid) for eid in elective_ids if str(eid).isdigit()]
        electives = Subject.query.filter(
            Subject.id.in_(clean_ids),
            Subject.is_elective.is_(True)
        ).all() if clean_ids else []

        student.electives.clear()
        student.electives.extend(electives)
        db.session.commit()

        assigned_names = ", ".join(e.code for e in electives) or "None"
        log_activity('info', f"Electives updated for student '{student.full_name}'.")
        SecurityAuditLog.log_event(
            action='ELECTIVES_ASSIGNED',
            details=f"Assigned electives [{assigned_names}] to student '{student.full_name}' (ID: {student.id})",
            user=actor,
            ip_address=get_client_ip(),
            severity='INFO'
        )

        return jsonify({"message": "Electives assigned successfully"})

    except (TypeError, ValueError):
        db.session.rollback()
        return jsonify({"error": "Invalid student or elective ID format."}), 400
    except Exception as e:
        db.session.rollback()
        current_app.logger.error(f"Error assigning electives: {e}")
        return jsonify({"error": "Failed to assign electives."}), 500