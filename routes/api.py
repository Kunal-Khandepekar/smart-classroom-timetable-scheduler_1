from flask import Blueprint, jsonify, request, session, g, current_app
from sqlalchemy import exc

from extensions import db
from models import (
    SchoolGroup, Grade, Stream, Semester, Department,
    Subject, Course, Teacher, User, SecurityAuditLog
)
from utils import generate_random_password, log_activity, validate_json_request
from security import login_required, role_required, get_client_ip

api_bp = Blueprint('api', __name__, url_prefix='/api')


def _require_admin_for_write(actor, resource_name):
    if session.get('role') != 'admin':
        SecurityAuditLog.log_event(
            action='RBAC_ACCESS_DENIED',
            details=f"Unauthorized {request.method} attempt on {resource_name}",
            user=actor,
            ip_address=get_client_ip(),
            severity='WARNING'
        )
        return jsonify({"message": "Forbidden: Admin privileges required."}), 403
    return None


@api_bp.route('/structure/<mode>', methods=['GET', 'POST'])
@api_bp.route('/structure/<mode>/<int:item_id>', methods=['PUT', 'DELETE'])
@login_required
def handle_structure_items(mode, item_id=None):
    """API endpoint for structure CRUD operations."""
    if mode not in ('school', 'college'):
        return jsonify({"message": "Invalid mode."}), 400

    if request.method == 'GET':
        items_data = []
        if mode == 'school':
            groups = SchoolGroup.query.options(
                db.joinedload(SchoolGroup.grades),
                db.joinedload(SchoolGroup.streams)
            ).all()
            for group in groups:
                items_data.append({
                    "id": group.id, "name": group.name,
                    "grades": [{"id": gr.id, "name": gr.name} for gr in group.grades],
                    "streams": [{"id": st.id, "name": st.name} for st in group.streams]
                })
        else:
            semesters = Semester.query.options(db.joinedload(Semester.departments)).all()
            for sem in semesters:
                items_data.append({
                    "id": sem.id, "name": sem.name,
                    "departments": [{"id": d.id, "name": d.name} for d in sem.departments]
                })
        return jsonify({"items": items_data})

    actor = User.query.get(session['user_id'])
    denied = _require_admin_for_write(actor, f"/api/structure/{mode}")
    if denied:
        return denied

    if request.method in ['POST', 'PUT']:
        data, error_response, status_code = validate_json_request()
        if error_response:
            return error_response, status_code

    try:
        if request.method == 'POST':
            name = (data.get('name') or '').strip()
            if not name:
                return jsonify({"message": "Name is required."}), 400

            if mode == 'school':
                new_group = SchoolGroup(name=name)
                db.session.add(new_group)
                db.session.flush()
                for grade in data.get('grades', []):
                    if grade.get('name'):
                        db.session.add(Grade(name=grade['name'].strip(), group_id=new_group.id))
                for stream in data.get('streams', []):
                    if stream.get('name'):
                        db.session.add(Stream(name=stream['name'].strip(), group_id=new_group.id))
                db.session.commit()
                log_activity('info', f"School group '{name}' created.")
                SecurityAuditLog.log_event('STRUCTURE_CREATED', f"Created school group '{name}'", actor, get_client_ip())
                return jsonify({"message": "Group created successfully!"})
            else:
                new_sem = Semester(name=name)
                db.session.add(new_sem)
                db.session.flush()
                for dept in data.get('departments', []):
                    if dept.get('name'):
                        db.session.add(Department(name=dept['name'].strip(), semester_id=new_sem.id))
                db.session.commit()
                log_activity('info', f"Semester '{name}' created.")
                SecurityAuditLog.log_event('STRUCTURE_CREATED', f"Created semester '{name}'", actor, get_client_ip())
                return jsonify({"message": "Semester created successfully!"})

        elif request.method == 'PUT':
            name = (data.get('name') or '').strip()
            if not name:
                return jsonify({"message": "Name is required."}), 400

            if mode == 'school':
                group = SchoolGroup.query.get_or_404(item_id)
                group.name = name

                existing_grades = {gr.id: gr for gr in group.grades}
                updated_grade_ids = {int(gr['id']) for gr in data.get('grades', []) if gr.get('id') and not str(gr['id']).startswith('new-')}
                for gid_to_del in existing_grades.keys() - updated_grade_ids:
                    db.session.delete(existing_grades[gid_to_del])
                for g_data in data.get('grades', []):
                    gid = g_data.get('id')
                    if gid and not str(gid).startswith('new-'):
                        existing_grades[int(gid)].name = g_data['name'].strip()
                    elif g_data.get('name'):
                        db.session.add(Grade(name=g_data['name'].strip(), group_id=group.id))

                existing_streams = {st.id: st for st in group.streams}
                updated_stream_ids = {int(st['id']) for st in data.get('streams', []) if st.get('id') and not str(st['id']).startswith('new-')}
                for sid_to_del in existing_streams.keys() - updated_stream_ids:
                    db.session.delete(existing_streams[sid_to_del])
                for s_data in data.get('streams', []):
                    sid = s_data.get('id')
                    if sid and not str(sid).startswith('new-'):
                        existing_streams[int(sid)].name = s_data['name'].strip()
                    elif s_data.get('name'):
                        db.session.add(Stream(name=s_data['name'].strip(), group_id=group.id))

                db.session.commit()
                log_activity('info', f"School group '{group.name}' updated.")
                SecurityAuditLog.log_event('STRUCTURE_UPDATED', f"Updated school group '{group.name}'", actor, get_client_ip())
                return jsonify({"message": "Group updated successfully!"})
            else:
                semester = Semester.query.get_or_404(item_id)
                semester.name = name

                existing_depts = {d.id: d for d in semester.departments}
                updated_dept_ids = {int(d['id']) for d in data.get('departments', []) if d.get('id') and not str(d['id']).startswith('new-')}
                for did_to_del in existing_depts.keys() - updated_dept_ids:
                    db.session.delete(existing_depts[did_to_del])
                for d_data in data.get('departments', []):
                    did = d_data.get('id')
                    if did and not str(did).startswith('new-'):
                        existing_depts[int(did)].name = d_data['name'].strip()
                    elif d_data.get('name'):
                        db.session.add(Department(name=d_data['name'].strip(), semester_id=semester.id))

                db.session.commit()
                log_activity('info', f"Semester '{semester.name}' updated.")
                SecurityAuditLog.log_event('STRUCTURE_UPDATED', f"Updated semester '{semester.name}'", actor, get_client_ip())
                return jsonify({"message": "Semester updated successfully!"})

        elif request.method == 'DELETE':
            if mode == 'school':
                group = SchoolGroup.query.get_or_404(item_id)
                label = group.name
                db.session.delete(group)
            else:
                semester = Semester.query.get_or_404(item_id)
                label = semester.name
                db.session.delete(semester)
            db.session.commit()
            log_activity('warning', f"Structure item '{label}' deleted.")
            SecurityAuditLog.log_event('STRUCTURE_DELETED', f"Deleted {mode} structure '{label}'", actor, get_client_ip(), 'WARNING')
            return jsonify({"message": "Item deleted successfully!"})

    except exc.IntegrityError:
        db.session.rollback()
        return jsonify({"message": "Database integrity error. Check for duplicate names or invalid IDs."}), 400
    except Exception as e:
        db.session.rollback()
        current_app.logger.error(f"Structure API error: {e}")
        return jsonify({"message": "An unexpected server error occurred."}), 500

    return jsonify({"message": "Method not allowed"}), 405


@api_bp.route('/subjects/parents/<mode>', methods=['GET'])
@login_required
def get_parent_data(mode):
    parents = []
    if mode == 'school':
        groups = SchoolGroup.query.options(db.joinedload(SchoolGroup.streams)).all()
        for group in groups:
            parents.append({
                "id": group.id,
                "name": group.name,
                "children": [{"id": s.id, "name": s.name} for s in group.streams]
            })
    elif mode == 'college':
        semesters = Semester.query.options(db.joinedload(Semester.departments)).all()
        for sem in semesters:
            parents.append({
                "id": sem.id,
                "name": sem.name,
                "children": [{"id": d.id, "name": d.name} for d in sem.departments]
            })
    return jsonify({"parents": parents})


@api_bp.route('/staff', methods=['GET', 'POST'])
@api_bp.route('/staff/<int:teacher_id>', methods=['PUT', 'DELETE'])
@login_required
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

        denied = _require_admin_for_write(actor, "/api/staff")
        if denied:
            return denied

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
        current_app.logger.error(f"Staff API error: {e}")
        return jsonify({"message": "An unexpected server error occurred."}), 500


@api_bp.route('/subjects/<mode>', methods=['GET', 'POST'])
@api_bp.route('/subjects/<mode>/<int:item_id>', methods=['PUT', 'DELETE'])
@login_required
def handle_subjects(mode, item_id=None):
    actor = User.query.get(session['user_id'])
    try:
        if request.method == 'GET':
            parent_id = request.args.get('parent_id', type=int)
            if not parent_id:
                return jsonify({"items": []})

            response = {"items": []}
            if mode == 'school':
                subjects = Subject.query.filter_by(stream_id=parent_id).all()
                response['items'] = [
                    {"id": s.id, "name": s.name, "code": s.code, "weekly_hours": s.weekly_hours, "is_elective": s.is_elective, "stream_id": s.stream_id}
                    for s in subjects
                ]
            elif mode == 'college':
                courses = Course.query.filter_by(department_id=parent_id).all()
                response['items'] = [
                    {"id": c.id, "name": c.name, "code": c.code, "credits": c.credits, "course_type": c.course_type, "department_id": c.department_id}
                    for c in courses
                ]
            return jsonify(response)

        denied = _require_admin_for_write(actor, f"/api/subjects/{mode}")
        if denied:
            return denied

        if request.method in ['POST', 'PUT']:
            data, error_response, status_code = validate_json_request()
            if error_response:
                return error_response, status_code

        if request.method == 'POST':
            code = (data.get('code') or '').strip()
            name = (data.get('name') or '').strip()
            if not code or not name:
                return jsonify({"message": "Name and Code are required fields."}), 400

            if mode == 'school':
                if Subject.query.filter_by(code=code).first():
                    return jsonify({"message": f"Subject code '{code}' already exists."}), 409
                new_item = Subject(
                    name=name, code=code,
                    weekly_hours=data['weekly_hours'],
                    is_elective=data.get('is_elective', False),
                    stream_id=data['stream_id']
                )
                db.session.add(new_item)
            else:
                if Course.query.filter_by(code=code).first():
                    return jsonify({"message": f"Course code '{code}' already exists."}), 409
                new_item = Course(
                    name=name, code=code,
                    credits=data['credits'],
                    course_type=data['course_type'],
                    department_id=data['department_id']
                )
                db.session.add(new_item)

            log_activity('info', f"{'Subject' if mode == 'school' else 'Course'} '{name}' created.")
            SecurityAuditLog.log_event('SUBJECT_CREATED', f"Created {mode} item '{name}' ({code})", actor, get_client_ip())
            message = f"{'Subject' if mode == 'school' else 'Course'} created successfully!"

        else:
            item = Subject.query.get_or_404(item_id) if mode == 'school' else Course.query.get_or_404(item_id)

            if request.method == 'PUT':
                new_code = (data.get('code') or '').strip()
                if not new_code:
                    return jsonify({"message": "Code is a required field."}), 400
                if item.code != new_code:
                    if (mode == 'school' and Subject.query.filter_by(code=new_code).first()) or \
                       (mode == 'college' and Course.query.filter_by(code=new_code).first()):
                        return jsonify({"message": f"{'Subject' if mode == 'school' else 'Course'} code '{new_code}' already exists."}), 409

                item.name = (data.get('name') or item.name).strip()
                item.code = new_code
                if mode == 'school':
                    item.weekly_hours = data['weekly_hours']
                    item.is_elective = data.get('is_elective', False)
                else:
                    item.credits = data['credits']
                    item.course_type = data['course_type']

                log_activity('info', f"{'Subject' if mode == 'school' else 'Course'} '{item.name}' updated.")
                SecurityAuditLog.log_event('SUBJECT_UPDATED', f"Updated {mode} item '{item.name}' ({new_code})", actor, get_client_ip())
                message = f"{'Subject' if mode == 'school' else 'Course'} updated successfully!"

            elif request.method == 'DELETE':
                item_name = item.name
                db.session.delete(item)
                log_activity('warning', f"{'Subject' if mode == 'school' else 'Course'} '{item_name}' deleted.")
                SecurityAuditLog.log_event('SUBJECT_DELETED', f"Deleted {mode} item '{item_name}'", actor, get_client_ip(), 'WARNING')
                message = f"{'Subject' if mode == 'school' else 'Course'} deleted successfully!"

        db.session.commit()
        return jsonify({"message": message})

    except exc.IntegrityError:
        db.session.rollback()
        return jsonify({"message": "Database integrity error. Check for duplicate codes or invalid IDs."}), 400
    except Exception as e:
        db.session.rollback()
        current_app.logger.error(f"Subjects API error: {e}")
        return jsonify({"message": "An unexpected server error occurred."}), 500


@api_bp.route('/staff/all_subjects', methods=['GET'])
@login_required
def get_all_subjects_for_staff():
    try:
        if getattr(g, 'app_mode', 'college') == 'school':
            subjects = Subject.query.order_by(Subject.name).all()
            subjects_list = [{"id": s.id, "name": s.name, "code": s.code, "type": "subject"} for s in subjects]
        else:
            courses = Course.query.order_by(Course.name).all()
            subjects_list = [{"id": c.id, "name": c.name, "code": c.code, "type": "course"} for c in courses]

        return jsonify({"subjects": subjects_list})
    except Exception as e:
        current_app.logger.error(f"Error fetching subjects for staff: {e}")
        return jsonify({"message": "Error fetching subjects."}), 500