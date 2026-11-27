from flask import Blueprint, jsonify, request, session, render_template, current_app
from sqlalchemy import exc

from extensions import db
from models import SchoolGroup, Grade, Stream, Semester, Department, User, SecurityAuditLog
from utils import log_activity, validate_json_request
from security import login_required, role_required, get_client_ip

structure_bp = Blueprint('structure', __name__, url_prefix='/structure')


@structure_bp.route('/')
@role_required('admin')
def manage_structure():
    return render_template('structure.html')


@structure_bp.route('/api/<mode>', methods=['GET'])
@login_required
def get_structure_items(mode):
    if mode not in ('school', 'college'):
        return jsonify({"message": "Invalid structure mode."}), 400

    items_data = []
    if mode == 'school':
        groups = SchoolGroup.query.options(
            db.joinedload(SchoolGroup.grades),
            db.joinedload(SchoolGroup.streams)
        ).all()
        for group in groups:
            items_data.append({
                "id": group.id,
                "name": group.name,
                "grades": [{"id": g.id, "name": g.name} for g in group.grades],
                "streams": [{"id": s.id, "name": s.name} for s in group.streams]
            })
    else:
        semesters = Semester.query.options(db.joinedload(Semester.departments)).all()
        for sem in semesters:
            items_data.append({
                "id": sem.id,
                "name": sem.name,
                "departments": [{"id": d.id, "name": d.name} for d in sem.departments]
            })
    return jsonify({"items": items_data})


@structure_bp.route('/api/school', methods=['POST'])
@structure_bp.route('/api/school/<int:item_id>', methods=['PUT', 'DELETE'])
@role_required('admin')
def handle_school_structure(item_id=None):
    actor = User.query.get(session['user_id'])

    try:
        if request.method == 'POST':
            data, error_response, status_code = validate_json_request()
            if error_response:
                return error_response, status_code

            name = (data.get('name') or '').strip()
            if not name or len(name) > 100:
                return jsonify({"message": "Valid group name is required (max 100 chars)."}), 400

            new_group = SchoolGroup(name=name)
            db.session.add(new_group)
            db.session.flush()

            for grade in data.get('grades', []):
                g_name = (grade.get('name') or '').strip()
                if g_name:
                    db.session.add(Grade(name=g_name, group_id=new_group.id))
            for stream in data.get('streams', []):
                s_name = (stream.get('name') or '').strip()
                if s_name:
                    db.session.add(Stream(name=s_name, group_id=new_group.id))

            db.session.commit()
            log_activity('info', f"School group '{name}' created.")
            SecurityAuditLog.log_event(
                action='SCHOOL_STRUCTURE_CREATED',
                details=f"Created school group '{name}' (ID: {new_group.id})",
                user=actor,
                ip_address=get_client_ip(),
                severity='INFO'
            )
            return jsonify({"message": "Group created successfully!"})

        group = SchoolGroup.query.get_or_404(item_id)

        if request.method == 'PUT':
            data, error_response, status_code = validate_json_request()
            if error_response:
                return error_response, status_code

            name = (data.get('name') or '').strip()
            if not name or len(name) > 100:
                return jsonify({"message": "Valid group name is required (max 100 chars)."}), 400

            group.name = name

            # Sync Grades
            grades_payload = data.get('grades', [])
            existing_grades = {g.id: g for g in group.grades}
            updated_grade_ids = {
                int(g['id']) for g in grades_payload
                if g.get('id') and not str(g['id']).startswith('new-') and str(g['id']).isdigit()
            }
            for gid_to_del in existing_grades.keys() - updated_grade_ids:
                db.session.delete(existing_grades[gid_to_del])
            for g_data in grades_payload:
                gid = g_data.get('id')
                g_name = (g_data.get('name') or '').strip()
                if gid and not str(gid).startswith('new-') and int(gid) in existing_grades:
                    if g_name:
                        existing_grades[int(gid)].name = g_name
                elif g_name:
                    db.session.add(Grade(name=g_name, group_id=group.id))

            # Sync Streams
            streams_payload = data.get('streams', [])
            existing_streams = {s.id: s for s in group.streams}
            updated_stream_ids = {
                int(s['id']) for s in streams_payload
                if s.get('id') and not str(s['id']).startswith('new-') and str(s['id']).isdigit()
            }
            for sid_to_del in existing_streams.keys() - updated_stream_ids:
                db.session.delete(existing_streams[sid_to_del])
            for s_data in streams_payload:
                sid = s_data.get('id')
                s_name = (s_data.get('name') or '').strip()
                if sid and not str(sid).startswith('new-') and int(sid) in existing_streams:
                    if s_name:
                        existing_streams[int(sid)].name = s_name
                elif s_name:
                    db.session.add(Stream(name=s_name, group_id=group.id))

            db.session.commit()
            log_activity('info', f"School group '{group.name}' updated.")
            SecurityAuditLog.log_event(
                action='SCHOOL_STRUCTURE_UPDATED',
                details=f"Updated school group '{group.name}' (ID: {group.id})",
                user=actor,
                ip_address=get_client_ip(),
                severity='INFO'
            )
            return jsonify({"message": "Group updated successfully!"})

        if request.method == 'DELETE':
            group_name = group.name
            db.session.delete(group)
            db.session.commit()
            log_activity('warning', f"School group '{group_name}' deleted.")
            SecurityAuditLog.log_event(
                action='SCHOOL_STRUCTURE_DELETED',
                details=f"Deleted school group '{group_name}' (ID: {item_id})",
                user=actor,
                ip_address=get_client_ip(),
                severity='WARNING'
            )
            return jsonify({"message": "Group deleted successfully!"})

        return jsonify({"message": "Method not allowed"}), 405

    except exc.IntegrityError:
        db.session.rollback()
        return jsonify({"message": "Database integrity error while updating school structure."}), 400
    except Exception as e:
        db.session.rollback()
        current_app.logger.error(f"School structure error: {e}")
        return jsonify({"message": "An unexpected server error occurred."}), 500


@structure_bp.route('/api/college', methods=['POST'])
@structure_bp.route('/api/college/<int:item_id>', methods=['PUT', 'DELETE'])
@role_required('admin')
def handle_college_structure(item_id=None):
    actor = User.query.get(session['user_id'])

    try:
        if request.method == 'POST':
            data, error_response, status_code = validate_json_request()
            if error_response:
                return error_response, status_code

            name = (data.get('name') or '').strip()
            if not name or len(name) > 100:
                return jsonify({"message": "Valid semester name is required (max 100 chars)."}), 400

            new_sem = Semester(name=name)
            db.session.add(new_sem)
            db.session.flush()

            for dept in data.get('departments', []):
                d_name = (dept.get('name') or '').strip()
                if d_name:
                    db.session.add(Department(name=d_name, semester_id=new_sem.id))

            db.session.commit()
            log_activity('info', f"Semester '{name}' created.")
            SecurityAuditLog.log_event(
                action='COLLEGE_STRUCTURE_CREATED',
                details=f"Created semester '{name}' (ID: {new_sem.id})",
                user=actor,
                ip_address=get_client_ip(),
                severity='INFO'
            )
            return jsonify({"message": "Semester created successfully!"})

        semester = Semester.query.get_or_404(item_id)

        if request.method == 'PUT':
            data, error_response, status_code = validate_json_request()
            if error_response:
                return error_response, status_code

            name = (data.get('name') or '').strip()
            if not name or len(name) > 100:
                return jsonify({"message": "Valid semester name is required (max 100 chars)."}), 400

            semester.name = name

            depts_payload = data.get('departments', [])
            existing_depts = {d.id: d for d in semester.departments}
            updated_dept_ids = {
                int(d['id']) for d in depts_payload
                if d.get('id') and not str(d['id']).startswith('new-') and str(d['id']).isdigit()
            }
            for did_to_del in existing_depts.keys() - updated_dept_ids:
                db.session.delete(existing_depts[did_to_del])
            for d_data in depts_payload:
                did = d_data.get('id')
                d_name = (d_data.get('name') or '').strip()
                if did and not str(did).startswith('new-') and int(did) in existing_depts:
                    if d_name:
                        existing_depts[int(did)].name = d_name
                elif d_name:
                    db.session.add(Department(name=d_name, semester_id=semester.id))

            db.session.commit()
            log_activity('info', f"Semester '{semester.name}' updated.")
            SecurityAuditLog.log_event(
                action='COLLEGE_STRUCTURE_UPDATED',
                details=f"Updated semester '{semester.name}' (ID: {semester.id})",
                user=actor,
                ip_address=get_client_ip(),
                severity='INFO'
            )
            return jsonify({"message": "Semester updated successfully!"})

        if request.method == 'DELETE':
            sem_name = semester.name
            db.session.delete(semester)
            db.session.commit()
            log_activity('warning', f"Semester '{sem_name}' deleted.")
            SecurityAuditLog.log_event(
                action='COLLEGE_STRUCTURE_DELETED',
                details=f"Deleted semester '{sem_name}' (ID: {item_id})",
                user=actor,
                ip_address=get_client_ip(),
                severity='WARNING'
            )
            return jsonify({"message": "Semester deleted successfully!"})

        return jsonify({"message": "Method not allowed"}), 405

    except exc.IntegrityError:
        db.session.rollback()
        return jsonify({"message": "Database integrity error while updating college structure."}), 400
    except Exception as e:
        db.session.rollback()
        current_app.logger.error(f"College structure error: {e}")
        return jsonify({"message": "An unexpected server error occurred."}), 500