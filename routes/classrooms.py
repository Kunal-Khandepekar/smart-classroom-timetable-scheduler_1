from flask import Blueprint, jsonify, request, session, render_template, current_app

from extensions import db
from models import Classroom, User, SecurityAuditLog
from utils import log_activity, validate_json_request
from security import login_required, role_required, get_client_ip

classrooms_bp = Blueprint('classrooms', __name__, url_prefix='/classrooms')


@classrooms_bp.route('/')
@role_required('admin')
def manage_classrooms():
    return render_template('classrooms.html')


@classrooms_bp.route('/api', methods=['GET', 'POST'])
@classrooms_bp.route('/api/<int:classroom_id>', methods=['PUT', 'DELETE'])
@login_required
def handle_classrooms(classroom_id=None):
    actor = User.query.get(session['user_id'])

    try:
        if request.method == 'GET':
            classrooms = Classroom.query.order_by(Classroom.room_id).all()
            classroom_list = []
            for c in classrooms:
                if isinstance(c.features, str):
                    features = [f.strip() for f in c.features.split(',') if f.strip()]
                else:
                    features = c.features or []

                classroom_list.append({
                    "id": c.id,
                    "room_id": c.room_id,
                    "capacity": c.capacity,
                    "features": features
                })
            return jsonify({"classrooms": classroom_list})

        if session.get('role') != 'admin':
            SecurityAuditLog.log_event(
                action='RBAC_ACCESS_DENIED',
                details=f"Non-admin user attempted {request.method} on /classrooms/api",
                user=actor,
                ip_address=get_client_ip(),
                severity='WARNING'
            )
            return jsonify({"message": "Forbidden: Admin privileges required."}), 403

        if request.method in ['POST', 'PUT']:
            data, error_response, status_code = validate_json_request()
            if error_response:
                return error_response, status_code

            room_id = (data.get('room_id') or '').strip()
            if not room_id or data.get('capacity') is None:
                return jsonify({"message": "Room ID and Capacity are required fields."}), 400
            try:
                capacity = int(data['capacity'])
                if capacity < 1 or capacity > 1000:
                    return jsonify({"message": "Capacity must be between 1 and 1000."}), 400
            except (TypeError, ValueError):
                return jsonify({"message": "Invalid capacity value."}), 400

        if request.method == 'POST':
            if Classroom.query.filter_by(room_id=room_id).first():
                return jsonify({"message": f"Classroom with ID '{room_id}' already exists."}), 409

            new_classroom = Classroom(
                room_id=room_id,
                capacity=capacity,
                features=data.get('features', [])
            )
            db.session.add(new_classroom)
            log_activity('info', f"Classroom '{room_id}' created.")
            SecurityAuditLog.log_event('CLASSROOM_CREATED', f"Created classroom '{room_id}' (cap {capacity})", actor, get_client_ip())
            message = "Classroom created successfully."

        else:
            classroom = Classroom.query.get_or_404(classroom_id)
            if request.method == 'PUT':
                if classroom.room_id != room_id and Classroom.query.filter_by(room_id=room_id).first():
                    return jsonify({"message": f"Classroom with ID '{room_id}' already exists."}), 409

                classroom.room_id = room_id
                classroom.capacity = capacity
                classroom.features = data.get('features', [])
                log_activity('info', f"Classroom '{classroom.room_id}' updated.")
                SecurityAuditLog.log_event('CLASSROOM_UPDATED', f"Updated classroom '{classroom.room_id}'", actor, get_client_ip())
                message = "Classroom updated successfully."

            elif request.method == 'DELETE':
                deleted_room = classroom.room_id
                db.session.delete(classroom)
                log_activity('warning', f"Classroom '{deleted_room}' deleted.")
                SecurityAuditLog.log_event('CLASSROOM_DELETED', f"Deleted classroom '{deleted_room}'", actor, get_client_ip(), 'WARNING')
                message = "Classroom deleted successfully."

        db.session.commit()
        return jsonify({"message": message})

    except Exception as e:
        db.session.rollback()
        current_app.logger.error(f"Classroom route error: {e}")
        return jsonify({"message": "An unexpected server error occurred."}), 500