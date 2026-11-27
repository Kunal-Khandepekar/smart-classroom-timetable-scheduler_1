import io
import csv
import random
from flask import (
    Blueprint, jsonify, request, session, render_template,
    g, send_file, current_app
)
from sqlalchemy import exc

from extensions import db
from models import (
    User, Student, StudentSection, Semester, Department,
    Course, Subject, SchoolGroup, SecurityAuditLog
)
from utils import generate_random_password, log_activity, validate_json_request
from security import role_required, validate_password_policy, get_client_ip

sections_bp = Blueprint('sections', __name__)

MAX_CSV_BYTES = 2 * 1024 * 1024  # 2 MB CSV upload cap


def sanitize_csv_cell(value: str) -> str:
    """Prevents CSV/Formula Injection (=, +, -, @, tab, CR) when exported to Excel."""
    cleaned = (value or '').strip()
    while cleaned and cleaned[0] in ('=', '+', '-', '@', '\t', '\r'):
        cleaned = cleaned[1:].lstrip()
    return cleaned


def get_section_query_filters(section_name, department_id=None, grade_id=None):
    if getattr(g, 'app_mode', 'college') == 'school':
        return {'name': section_name, 'grade_id': grade_id}
    return {'name': section_name, 'department_id': department_id}


def get_available_section_capacity(section_id, exclude_student_id=None):
    section = StudentSection.query.get_or_404(section_id)
    enrolled_count = len([
        student for student in section.students
        if exclude_student_id is None or student.id != exclude_student_id
    ])
    return section, enrolled_count


def find_or_create_section(section_name, department_id=None, grade_id=None):
    app_mode = getattr(g, 'app_mode', 'college')
    existing_section = StudentSection.query.filter_by(
        **get_section_query_filters(section_name, department_id=department_id, grade_id=grade_id)
    ).first()

    if existing_section:
        if len(existing_section.students) < existing_section.capacity:
            return existing_section

        scoped_sections = StudentSection.query.filter(StudentSection.name.like(f"{section_name}%"))
        if app_mode == 'school':
            scoped_sections = scoped_sections.filter_by(grade_id=grade_id)
        else:
            scoped_sections = scoped_sections.filter_by(department_id=department_id)
        section_count = scoped_sections.count()
        new_section_name = f"{section_name} - {section_count + 1}"

        if app_mode == 'school':
            new_section = StudentSection(name=new_section_name, capacity=30, grade_id=grade_id)
        else:
            new_section = StudentSection(name=new_section_name, capacity=30, department_id=department_id)

        db.session.add(new_section)
        db.session.flush()
        return new_section
    else:
        if app_mode == 'school':
            new_section = StudentSection(name=section_name, capacity=30, grade_id=grade_id)
        else:
            new_section = StudentSection(name=section_name, capacity=30, department_id=department_id)

        db.session.add(new_section)
        db.session.flush()
        return new_section


@sections_bp.route('/sections')
@role_required('admin')
def manage_sections():
    app_mode = getattr(g, 'app_mode', 'college')
    initial_primary_data = []

    if app_mode == 'school':
        groups = SchoolGroup.query.options(
            db.joinedload(SchoolGroup.grades),
            db.joinedload(SchoolGroup.streams)
        ).all()
        initial_primary_data = [{
            "id": group.id,
            "name": group.name,
            "grades": [{"id": grade.id, "name": grade.name} for grade in group.grades],
            "streams": [{"id": stream.id, "name": stream.name} for stream in group.streams]
        } for group in groups]
    else:
        semesters = Semester.query.options(db.joinedload(Semester.departments)).all()
        initial_primary_data = [{
            "id": semester.id,
            "name": semester.name,
            "departments": [{"id": dept.id, "name": dept.name} for dept in semester.departments]
        } for semester in semesters]

    return render_template('sections.html', initial_primary_data=initial_primary_data)


@sections_bp.route('/api/sections', methods=['GET', 'POST'])
@sections_bp.route('/api/sections/<int:section_id>', methods=['PUT', 'DELETE'])
@role_required('admin')
def handle_sections(section_id=None):
    actor = User.query.get(session['user_id'])
    app_mode = getattr(g, 'app_mode', 'college')

    try:
        if request.method == 'GET':
            parent_id = request.args.get('parent_id', type=int)
            if not parent_id:
                return jsonify({"sections": []})

            query = StudentSection.query.options(
                db.joinedload(StudentSection.students).joinedload(Student.user),
                db.joinedload(StudentSection.students).joinedload(Student.electives)
            )
            if app_mode == 'school':
                sections = query.filter_by(grade_id=parent_id).order_by(StudentSection.name).all()
            else:
                sections = query.filter_by(department_id=parent_id).order_by(StudentSection.name).all()

            section_list = []
            for s in sections:
                section_list.append({
                    "id": s.id,
                    "name": s.name,
                    "capacity": s.capacity,
                    "students": sorted([{
                        "id": stu.id,
                        "full_name": stu.full_name,
                        "user": {"username": stu.user.username, "email": stu.user.email},
                        "electives": [{"id": e.id, "name": e.name} for e in stu.electives]
                    } for stu in s.students], key=lambda x: x['full_name'])
                })
            return jsonify({"sections": section_list})

        if request.method in ['POST', 'PUT']:
            data, error_response, status_code = validate_json_request()
            if error_response:
                return error_response, status_code
            if not data.get('name') or data.get('capacity') is None:
                return jsonify({"message": "Name and Capacity are required."}), 400

        if request.method == 'POST':
            sec_name = data['name'].strip()
            new_section = StudentSection(name=sec_name, capacity=int(data['capacity']))
            if app_mode == 'school':
                new_section.grade_id = data['grade_id']
            else:
                new_section.department_id = data['department_id']
            db.session.add(new_section)
            message = f"{'Section' if app_mode == 'school' else 'Batch'} created."
            log_activity('info', message)
            SecurityAuditLog.log_event('SECTION_CREATED', f"Created section '{sec_name}'", actor, get_client_ip())

        else:
            section = StudentSection.query.get_or_404(section_id)
            if request.method == 'PUT':
                enrolled_count = len(section.students)
                if int(data['capacity']) < enrolled_count:
                    return jsonify({"message": f"Capacity cannot be lower than current enrolled students ({enrolled_count})."}), 400
                section.name = data['name'].strip()
                section.capacity = int(data['capacity'])
                message = f"{'Section' if app_mode == 'school' else 'Batch'} updated."
                log_activity('info', f"{'Section' if app_mode == 'school' else 'Batch'} '{section.name}' updated.")
                SecurityAuditLog.log_event('SECTION_UPDATED', f"Updated section '{section.name}'", actor, get_client_ip())

            elif request.method == 'DELETE':
                sec_name = section.name
                for student in section.students:
                    student.section_id = None
                db.session.delete(section)
                message = f"{'Section' if app_mode == 'school' else 'Batch'} deleted."
                log_activity('warning', f"Section '{sec_name}' deleted.")
                SecurityAuditLog.log_event('SECTION_DELETED', f"Deleted section '{sec_name}'", actor, get_client_ip(), 'WARNING')

        db.session.commit()
        return jsonify({"message": message})

    except Exception as e:
        db.session.rollback()
        current_app.logger.error(f"Sections route error: {e}")
        return jsonify({"message": "An unexpected server error occurred."}), 500


@sections_bp.route('/api/students', methods=['POST'])
@sections_bp.route('/api/students/<int:student_id>', methods=['PUT', 'DELETE'])
@role_required('admin')
def handle_students(student_id=None):
    actor = User.query.get(session['user_id'])
    app_mode = getattr(g, 'app_mode', 'college')

    try:
        if request.method in ['POST', 'PUT']:
            data, error_response, status_code = validate_json_request()
            if error_response:
                return error_response, status_code
            if not data.get('full_name') or not data.get('username') or not data.get('section_id'):
                return jsonify({"message": "Full Name, Username, and Section are required."}), 400

        if request.method == 'POST':
            username = data['username'].strip()
            full_name = data['full_name'].strip()
            email = data.get('email').strip() if data.get('email') else None

            if User.query.filter_by(username=username).first():
                return jsonify({"message": "Username already exists."}), 409
            if email and User.query.filter_by(email=email).first():
                return jsonify({"message": "Email already exists."}), 409

            raw_password = data.get('password')
            generated_temp = False
            if raw_password:
                valid_pw, pw_err = validate_password_policy(raw_password)
                if not valid_pw:
                    return jsonify({"message": pw_err}), 400
            else:
                raw_password = generate_random_password()
                generated_temp = True

            section, enrolled_count = get_available_section_capacity(data['section_id'])
            if enrolled_count >= section.capacity:
                return jsonify({"message": f"{'Section' if app_mode == 'school' else 'Batch'} '{section.name}' is full ({enrolled_count}/{section.capacity})."}), 400

            new_user = User(username=username, email=email, role='student')
            new_user.set_password(raw_password)
            db.session.add(new_user)
            db.session.flush()

            new_student = Student(full_name=full_name, section_id=data['section_id'], user_id=new_user.id)
            db.session.add(new_student)

            if data.get('electives'):
                elective_names = [e.strip() for e in data['electives'].split(',') if e.strip()]
                for elective_name in elective_names:
                    if app_mode == 'school':
                        elective = db.session.query(Subject).filter_by(name=elective_name, is_elective=True).first()
                    else:
                        elective = db.session.query(Course).filter_by(name=elective_name, course_type='elective').first()
                    if elective:
                        new_student.electives.append(elective)

            message = (
                f"Student created successfully. Temporary password: {raw_password}"
                if generated_temp else "Student created successfully."
            )
            log_activity('info', f"Student '{full_name}' created.")
            SecurityAuditLog.log_event('STUDENT_CREATED', f"Created student '{full_name}' ({username})", actor, get_client_ip())

        else:
            student = Student.query.get_or_404(student_id)
            user = student.user

            if request.method == 'PUT':
                username = data['username'].strip()
                email = data.get('email').strip() if data.get('email') else None

                if user.username != username and User.query.filter_by(username=username).first():
                    return jsonify({"message": "Username already exists."}), 409
                if email and user.email != email and User.query.filter_by(email=email).first():
                    return jsonify({"message": "Email already exists."}), 409

                target_section, enrolled_count = get_available_section_capacity(data['section_id'], exclude_student_id=student.id)
                if enrolled_count >= target_section.capacity:
                    return jsonify({"message": f"{'Section' if app_mode == 'school' else 'Batch'} '{target_section.name}' is full ({enrolled_count}/{target_section.capacity})."}), 400

                if data.get('password'):
                    valid_pw, pw_err = validate_password_policy(data['password'])
                    if not valid_pw:
                        return jsonify({"message": pw_err}), 400
                    user.set_password(data['password'])

                user.username = username
                user.email = email
                student.full_name = data['full_name'].strip()
                student.section_id = data['section_id']

                student.electives.clear()
                if data.get('electives'):
                    elective_names = [e.strip() for e in data['electives'].split(',') if e.strip()]
                    for elective_name in elective_names:
                        if app_mode == 'school':
                            elective = db.session.query(Subject).filter_by(name=elective_name, is_elective=True).first()
                        else:
                            elective = db.session.query(Course).filter_by(name=elective_name, course_type='elective').first()
                        if elective:
                            student.electives.append(elective)

                message = "Student updated successfully."
                log_activity('info', f"Student '{student.full_name}' updated.")
                SecurityAuditLog.log_event('STUDENT_UPDATED', f"Updated student '{student.full_name}' ({username})", actor, get_client_ip())

            elif request.method == 'DELETE':
                deleted_name = student.full_name
                db.session.delete(user)
                message = "Student deleted successfully."
                log_activity('warning', f"Student '{deleted_name}' deleted.")
                SecurityAuditLog.log_event('STUDENT_DELETED', f"Deleted student '{deleted_name}'", actor, get_client_ip(), 'WARNING')

        db.session.commit()
        return jsonify({"message": message})

    except exc.IntegrityError:
        db.session.rollback()
        return jsonify({"message": "Database integrity error. Check for duplicate data."}), 400
    except Exception as e:
        db.session.rollback()
        current_app.logger.error(f"Student CRUD error: {e}")
        return jsonify({"message": "An unexpected server error occurred."}), 500


@sections_bp.route('/api/students/bulk_upload', methods=['POST'])
@role_required('admin')
def bulk_upload_students():
    actor = User.query.get(session['user_id'])
    app_mode = getattr(g, 'app_mode', 'college')

    if 'file' not in request.files:
        return jsonify({"message": "No file part"}), 400
    file = request.files['file']
    if file.filename == '':
        return jsonify({"message": "No selected file"}), 400

    parent_id = request.form.get('parent_id', type=int)
    if not parent_id:
        return jsonify({"message": "No Grade/Department selected."}), 400

    if not file.filename.lower().endswith('.csv'):
        return jsonify({"message": "Invalid file type. Please upload a CSV."}), 400

    raw_bytes = file.stream.read(MAX_CSV_BYTES + 1)
    if len(raw_bytes) > MAX_CSV_BYTES:
        return jsonify({"message": "CSV file exceeds maximum size limit (2 MB)."}), 413

    try:
        stream = io.StringIO(raw_bytes.decode("utf-8-sig"), newline=None)
        csv_reader = csv.reader(stream)
        next(csv_reader, None)  # Skip header

        imported_count, failed_count = 0, 0

        for row in csv_reader:
            try:
                if app_mode == 'school':
                    if len(row) < 2:
                        raise ValueError("Row must have at least 2 columns")
                    full_name = sanitize_csv_cell(row[0])
                    section_name = sanitize_csv_cell(row[1])
                    email = sanitize_csv_cell(row[2]) if len(row) > 2 and row[2].strip() else None
                    semester_name, department_name = None, None
                else:
                    if len(row) < 4:
                        raise ValueError("Row must have at least 4 columns")
                    full_name = sanitize_csv_cell(row[0])
                    section_name = sanitize_csv_cell(row[1])
                    semester_name = sanitize_csv_cell(row[2]) if len(row) > 2 and row[2].strip() else None
                    department_name = sanitize_csv_cell(row[3]) if len(row) > 3 and row[3].strip() else None
                    email = sanitize_csv_cell(row[4]) if len(row) > 4 and row[4].strip() else None

                if not full_name or not section_name:
                    raise ValueError("Full Name and Section are required")

                if app_mode == 'college':
                    if not semester_name or not department_name:
                        raise ValueError("Semester and Department are required")

                    existing_student = db.session.query(Student).join(User).join(StudentSection).join(Department).join(Semester).filter(
                        User.username == "".join(full_name.lower().split()),
                        Semester.name == semester_name,
                        Department.name == department_name
                    ).first()
                    if existing_student:
                        raise ValueError("Duplicate student in semester/department")

                    semester = Semester.query.filter_by(name=semester_name).first()
                    if not semester:
                        raise ValueError("Semester not found")
                    department = Department.query.filter_by(semester_id=semester.id, name=department_name).first()
                    if not department:
                        raise ValueError("Department not found")

                    target_section = find_or_create_section(section_name, department_id=department.id)
                else:
                    section = StudentSection.query.filter_by(name=section_name).first()
                    target_section = find_or_create_section(section_name, grade_id=section.grade_id if section else parent_id)

                username = "".join(ch for ch in full_name.lower() if ch.isalnum()) or f"student{random.randint(100, 999)}"
                if User.query.filter_by(username=username).first():
                    username = f"{username}{random.randint(10, 99)}"
                if email and User.query.filter_by(email=email).first():
                    raise ValueError("Email already exists")

                with db.session.begin_nested():
                    new_user = User(username=username, email=email, role='student')
                    new_user.set_password(generate_random_password())
                    db.session.add(new_user)
                    db.session.flush()
                    new_student = Student(full_name=full_name, section_id=target_section.id, user_id=new_user.id)
                    db.session.add(new_student)
                    db.session.flush()
                imported_count += 1
            except Exception:
                failed_count += 1
                continue

        db.session.commit()
        log_activity('info', f"Bulk imported {imported_count} students. {failed_count} rows failed.")
        SecurityAuditLog.log_event(
            action='STUDENTS_BULK_IMPORTED',
            details=f"CSV import completed: {imported_count} imported, {failed_count} failed",
            user=actor,
            ip_address=get_client_ip(),
            severity='INFO'
        )
        return jsonify({"message": f"Successfully imported {imported_count} students. Failed rows: {failed_count}."})
    except Exception as e:
        db.session.rollback()
        current_app.logger.error(f"Bulk upload error: {e}")
        return jsonify({"message": "An error occurred during CSV processing."}), 500


@sections_bp.route('/download_csv_template')
@role_required('admin')
def download_csv_template():
    """Download CSV template for bulk student import."""
    app_mode = getattr(g, 'app_mode', 'college')
    output = io.StringIO()
    writer = csv.writer(output)

    if app_mode == 'school':
        writer.writerow(['Full Name', 'Section Name', 'Email (Optional)'])
    else:
        writer.writerow(['Full Name', 'Section Name', 'Semester', 'Department', 'Email (Optional)'])

    sample_names = [
        'John Doe', 'Jane Smith', 'Ravi Kumar', 'Priya Sharma', 'Michael Johnson',
        'Sarah Wilson', 'David Brown', 'Lisa Garcia', 'Robert Martinez', 'Jennifer Davis'
    ]
    template_sections = ['Section A', 'Section B', 'Section C']

    semesters = db.session.query(Semester).all() if app_mode == 'college' else []
    departments = db.session.query(Department).all() if app_mode == 'college' else []

    for i, name in enumerate(sample_names):
        email = f"{name.lower().replace(' ', '.')}@example.com"
        section = template_sections[i % len(template_sections)]
        if app_mode == 'school':
            writer.writerow([name, section, email])
        else:
            sem_name = semesters[i % len(semesters)].name if semesters else "SEM 1"
            dept_name = departments[i % len(departments)].name if departments else "CSE"
            writer.writerow([name, section, sem_name, dept_name, email])

    output.seek(0)
    mem = io.BytesIO()
    mem.write(output.getvalue().encode('utf-8'))
    mem.seek(0)

    return send_file(
        mem,
        mimetype='text/csv',
        as_attachment=True,
        download_name='student_import_template.csv'
    )