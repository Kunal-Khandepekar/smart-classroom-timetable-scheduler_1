import time
import json
from flask import (
    Blueprint, request, session, g, jsonify,
    render_template, make_response, current_app
)
from sqlalchemy.orm import joinedload
from models import (
    db, Teacher, User, StudentSection, Classroom, Subject,
    Course, AppConfig, TimetableEntry, Department, SecurityAuditLog
)
from utils import log_activity
from security import login_required, role_required, get_client_ip

timetable_bp = Blueprint('timetable', __name__)


@timetable_bp.route('/timetable')
@login_required
def view_timetable():
    """Renders the main timetable view page."""
    working_days_cfg = AppConfig.query.filter_by(key='working_days').first()
    working_days_raw = working_days_cfg.value if working_days_cfg else 'Monday - Friday'

    if working_days_raw.startswith('['):
        working_days = json.loads(working_days_raw)
    elif 'Monday - Saturday' in working_days_raw:
        working_days = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday']
    else:
        working_days = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday']

    start_cfg = AppConfig.query.filter_by(key='start_time').first()
    end_cfg = AppConfig.query.filter_by(key='end_time').first()
    dur_cfg = AppConfig.query.filter_by(key='period_duration').first()
    breaks_cfg = AppConfig.query.filter_by(key='breaks').first()

    settings = {
        'start_time': start_cfg.value if start_cfg else '09:00',
        'end_time': end_cfg.value if end_cfg else '17:00',
        'period_duration': dur_cfg.value if dur_cfg else '60',
        'working_days': working_days,
        'breaks': json.loads(breaks_cfg.value) if breaks_cfg else [],
    }

    student_section_id = None
    if session.get('role') == 'student':
        current_user = User.query.get(session['user_id'])
        student_section_id = current_user.student.section_id if current_user and current_user.student else None

    return render_template('timetable.html', settings=settings, student_section_id=student_section_id)


@timetable_bp.route('/api/timetable_data')
@login_required
def get_timetable_data():
    """API endpoint to get timetable data with real-time HMAC integrity verification."""
    actor = User.query.get(session['user_id'])
    secret_key = current_app.config['INTEGRITY_SECRET']

    try:
        entries_query = TimetableEntry.query.options(
            joinedload(TimetableEntry.teacher),
            joinedload(TimetableEntry.section),
            joinedload(TimetableEntry.classroom),
            joinedload(TimetableEntry.subject),
            joinedload(TimetableEntry.course)
        )

        if session.get('role') == 'student':
            student = actor.student if actor else None
            if not student or not student.section_id:
                return jsonify([])
            entries_query = entries_query.filter(TimetableEntry.section_id == student.section_id)

        entries = entries_query.all()

        timetable_data = []
        tampered_ids = []

        for entry in entries:
            semester_name = "Unknown"
            department_name = "Unknown"

            if entry.section and getattr(entry.section, 'department', None):
                department_name = entry.section.department.name
                if getattr(entry.section.department, 'semester', None):
                    semester_name = entry.section.department.semester.name

            is_signed = bool(entry.integrity_hmac)
            is_valid = entry.verify_integrity(secret_key) if is_signed else True
            if is_signed and not is_valid:
                tampered_ids.append(entry.id)

            timetable_data.append({
                'id': entry.id,
                'day': entry.day,
                'period': entry.period,
                'teacher_id': entry.teacher_id,
                'teacher_name': entry.teacher.full_name if entry.teacher else 'Unknown',
                'section_id': entry.section_id,
                'section_name': entry.section.name if entry.section else 'Unknown',
                'classroom_id': entry.classroom_id,
                'classroom_name': entry.classroom.room_id if entry.classroom else 'Unknown',
                'subject_id': entry.subject_id,
                'subject_name': entry.subject.name if entry.subject else None,
                'course_id': entry.course_id,
                'course_name': entry.course.name if entry.course else None,
                'semester_name': semester_name,
                'department_name': department_name,
                'integrity_verified': is_valid if is_signed else None
            })

        if tampered_ids:
            SecurityAuditLog.log_event(
                action='TIMETABLE_TAMPER_DETECTED',
                details=f"HMAC verification failed for TimetableEntry IDs: {tampered_ids}",
                user=actor,
                ip_address=get_client_ip(),
                severity='CRITICAL'
            )

        return jsonify(timetable_data)

    except Exception as e:
        current_app.logger.error(f"Error fetching timetable data: {e}")
        return jsonify({'error': 'Failed to fetch timetable data'}), 500


@timetable_bp.route('/api/verify_timetable_integrity', methods=['GET'])
@role_required('admin')
def verify_timetable_integrity():
    """Verifies cryptographic integrity of all TimetableEntry rows AND the AuditLog hash chain."""
    secret_key = current_app.config['INTEGRITY_SECRET']
    entries = TimetableEntry.query.all()

    tampered_entries = []
    unsigned_count = 0
    for entry in entries:
        if not entry.integrity_hmac:
            unsigned_count += 1
        elif not entry.verify_integrity(secret_key):
            tampered_entries.append(entry.id)

    audit_chain_valid, tampered_log_id = SecurityAuditLog.verify_chain()

    if tampered_entries or not audit_chain_valid:
        actor = User.query.get(session['user_id'])
        SecurityAuditLog.log_event(
            action='SYSTEM_INTEGRITY_BREACH',
            details=f"Tampered timetable IDs: {tampered_entries}; Audit chain valid: {audit_chain_valid} (broken at ID {tampered_log_id})",
            user=actor,
            ip_address=get_client_ip(),
            severity='CRITICAL'
        )

    return jsonify({
        'timetable_status': 'COMPROMISED' if tampered_entries else 'VERIFIED',
        'total_entries': len(entries),
        'unsigned_entries': unsigned_count,
        'tampered_entry_ids': tampered_entries,
        'audit_log_chain_status': 'INTACT' if audit_chain_valid else 'BROKEN',
        'broken_audit_log_id': tampered_log_id
    })


@timetable_bp.route('/api/generate_timetable', methods=['POST'])
@role_required('admin')
def generate_timetable():
    """Generate timetable using the advanced algorithm and sign every entry with HMAC-SHA256."""
    actor = User.query.get(session['user_id'])
    secret_key = current_app.config['INTEGRITY_SECRET']
    app_mode = getattr(g, 'app_mode', 'college')

    try:
        TimetableEntry.query.delete()
        db.session.commit()

        sections_with_students = StudentSection.query.filter(
            StudentSection.students.any()
        ).options(
            joinedload(StudentSection.department).joinedload(Department.semester),
            joinedload(StudentSection.grade)
        ).all()

        if not sections_with_students:
            return jsonify({'error': 'No sections with students found'}), 400

        teachers = Teacher.query.options(joinedload(Teacher.courses)).all()
        classrooms = Classroom.query.all()
        subjects_or_courses = Subject.query.all() if app_mode == "school" else Course.query.all()

        settings = {
            'working_days': json.loads(AppConfig.query.filter_by(key='working_days').first().value),
            'start_time': AppConfig.query.filter_by(key='start_time').first().value,
            'end_time': AppConfig.query.filter_by(key='end_time').first().value,
            'period_duration': int(AppConfig.query.filter_by(key='period_duration').first().value),
            'breaks': json.loads(AppConfig.query.filter_by(key='breaks').first().value)
        }

        from advanced_timetable_generator import TimetableGenerator

        generator = TimetableGenerator(
            sections=sections_with_students,
            teachers=teachers,
            classrooms=classrooms,
            subjects_or_courses=subjects_or_courses,
            settings=settings,
            app_mode=app_mode
        )

        start_time = time.time()
        algorithm_entries = generator.generate()

        if not algorithm_entries:
            return jsonify({'error': 'Failed to generate timetable entries'}), 500

        total_saved = 0
        assigned_resources = {'times': {}}

        for entry_data in algorithm_entries:
            required_fields = ["day", "period", "teacher_id", "section_id", "classroom_id"]
            if not all(field in entry_data for field in required_fields):
                continue

            if app_mode == "school":
                entry_data['course_id'] = None
                if 'subject_id' not in entry_data:
                    continue
            else:
                entry_data['subject_id'] = None
                if 'course_id' not in entry_data:
                    continue

            day = entry_data['day']
            period = entry_data['period']
            teacher_id = entry_data['teacher_id']
            classroom_id = entry_data['classroom_id']
            section_id = entry_data['section_id']
            time_key = (day, period)

            if section_id in assigned_resources['times']:
                if time_key in assigned_resources['times'][section_id]:
                    continue
            else:
                assigned_resources['times'][section_id] = set()

            if not Teacher.query.get(teacher_id):
                continue
            if not Classroom.query.get(classroom_id):
                continue
            if not StudentSection.query.get(section_id):
                continue

            if app_mode == 'college' and entry_data.get('course_id'):
                if not Course.query.get(entry_data['course_id']):
                    continue
            if app_mode == 'school' and entry_data.get('subject_id'):
                if not Subject.query.get(entry_data['subject_id']):
                    continue

            timetable_entry = TimetableEntry(
                day=day,
                period=period,
                teacher_id=teacher_id,
                section_id=section_id,
                classroom_id=classroom_id,
                subject_id=entry_data.get('subject_id'),
                course_id=entry_data.get('course_id')
            )
            timetable_entry.sign(secret_key)  # Cryptographic HMAC signature

            db.session.add(timetable_entry)
            assigned_resources['times'][section_id].add(time_key)
            total_saved += 1

        total_activities = len(algorithm_entries)
        assignment_accuracy = (total_saved / total_activities * 100) if total_activities > 0 else 0

        try:
            fitness_score = getattr(generator, 'last_fitness_score', 0.85)
            fitness_accuracy = min(100, max(0, fitness_score * 100))
        except Exception:
            fitness_accuracy = 85.0

        accuracy = min(100, max(0, round((assignment_accuracy * 0.6) + (fitness_accuracy * 0.4), 1)))
        gen_time = round(time.time() - start_time, 2)

        accuracy_config = AppConfig.query.filter_by(key='last_schedule_accuracy').first()
        if accuracy_config:
            accuracy_config.value = str(accuracy)
        else:
            db.session.add(AppConfig(key='last_schedule_accuracy', value=str(accuracy)))

        gen_time_config = AppConfig.query.filter_by(key='last_generation_time').first()
        if gen_time_config:
            gen_time_config.value = str(gen_time)
        else:
            db.session.add(AppConfig(key='last_generation_time', value=str(gen_time)))

        db.session.commit()

        log_activity('info', f'Successfully generated timetable with {total_saved} entries')
        SecurityAuditLog.log_event(
            action='TIMETABLE_GENERATED',
            details=f"Generated & HMAC-signed {total_saved} timetable entries across {len(sections_with_students)} sections in {gen_time}s",
            user=actor,
            ip_address=get_client_ip(),
            severity='INFO'
        )

        return jsonify({
            "message": f"Timetable generated and cryptographically signed ({total_saved} entries)",
            "entries_count": total_saved,
            "sections_processed": len(sections_with_students)
        })

    except Exception as e:
        db.session.rollback()
        current_app.logger.error(f"Error saving timetable: {e}")
        log_activity('error', 'Error saving timetable.')
        return jsonify({"error": "Failed to generate and save timetable."}), 500


@timetable_bp.route('/api/clear_timetable', methods=['POST'])
@role_required('admin')
def clear_timetable():
    """Clear all timetable entries."""
    actor = User.query.get(session['user_id'])
    try:
        deleted_count = TimetableEntry.query.delete()
        db.session.commit()

        log_activity('info', 'Timetable cleared')
        SecurityAuditLog.log_event(
            action='TIMETABLE_CLEARED',
            details=f"Cleared {deleted_count} timetable entries",
            user=actor,
            ip_address=get_client_ip(),
            severity='WARNING'
        )
        return jsonify({'message': 'Timetable cleared successfully'})

    except Exception as e:
        db.session.rollback()
        current_app.logger.error(f"Error clearing timetable: {e}")
        return jsonify({'error': 'Failed to clear timetable'}), 500


@timetable_bp.route('/api/export_timetable', methods=['GET'])
@login_required
def export_timetable():
    """Export timetable as a PDF, with one section timetable per page."""
    try:
        semester_filter = request.args.get('semester', type=str)
        department_filter = request.args.get('department', type=str)
        section_filter = request.args.get('section', type=str)

        entries_query = TimetableEntry.query.options(
            joinedload(TimetableEntry.teacher),
            joinedload(TimetableEntry.section).joinedload(StudentSection.department).joinedload(Department.semester),
            joinedload(TimetableEntry.section).joinedload(StudentSection.grade),
            joinedload(TimetableEntry.classroom),
            joinedload(TimetableEntry.subject),
            joinedload(TimetableEntry.course)
        )

        if session.get('role') == 'student':
            current_user = User.query.get(session['user_id'])
            student = current_user.student if current_user else None
            if not student or not student.section_id:
                return jsonify({'error': 'No timetable available for this student'}), 404

            entries_query = entries_query.filter(TimetableEntry.section_id == student.section_id)

            if not section_filter and student.section:
                section_filter = student.section.name

            if not semester_filter:
                if student.section and student.section.department and student.section.department.semester:
                    semester_filter = student.section.department.semester.name
                elif student.section and student.section.grade:
                    semester_filter = student.section.grade.name

            if not department_filter and student.section and student.section.department:
                department_filter = student.section.department.name

        entries = entries_query.order_by(TimetableEntry.section_id, TimetableEntry.period).all()

        working_days_raw = AppConfig.query.filter_by(key='working_days').first()
        if working_days_raw:
            try:
                working_days = json.loads(working_days_raw.value)
            except Exception:
                working_days = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday']
        else:
            working_days = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday']

        section_groups = {}
        for entry in entries:
            semester_name = "Unknown"
            department_name = "Unknown"

            if entry.section and entry.section.department:
                department_name = entry.section.department.name
                if entry.section.department.semester:
                    semester_name = entry.section.department.semester.name
            elif entry.section and entry.section.grade:
                semester_name = entry.section.grade.name

            section_name = entry.section.name if entry.section else "Unknown"

            if semester_filter and semester_name != semester_filter:
                continue
            if department_filter and department_name != department_filter:
                continue
            if section_filter and section_name != section_filter:
                continue

            key = (semester_name, department_name, section_name)
            section_groups.setdefault(key, []).append(entry)

        settings = {
            'start_time': (AppConfig.query.filter_by(key='start_time').first() or AppConfig(key='start_time', value='09:00')).value,
            'period_duration': int((AppConfig.query.filter_by(key='period_duration').first() or AppConfig(key='period_duration', value='60')).value),
        }

        pdf_bytes = build_timetable_pdf(section_groups, working_days, settings)

        response = make_response(pdf_bytes)
        response.headers['Content-Type'] = 'application/pdf'
        filename_parts = ['timetable']
        if semester_filter:
            filename_parts.append(semester_filter.replace(' ', '_'))
        if department_filter:
            filename_parts.append(department_filter.replace(' ', '_'))
        if section_filter:
            filename_parts.append(section_filter.replace(' ', '_'))
        filename = "_".join(filename_parts) + '.pdf'

        response.headers['Content-Disposition'] = f'attachment; filename={filename}'
        return response

    except Exception as e:
        current_app.logger.error(f"Error exporting timetable: {e}")
        return jsonify({'error': 'Failed to export timetable'}), 500


def build_timetable_pdf(section_groups, working_days, settings=None):
    """Build a small dependency-free PDF. Uses one landscape page per timetable."""

    def pdf_text(value):
        value = str(value or "")
        value = value.encode('latin-1', 'replace').decode('latin-1')
        return value.replace('\\', '\\\\').replace('(', '\\(').replace(')', '\\)')

    def text_cmd(x, y, text, size=9):
        return f"BT /F1 {size} Tf {x:.1f} {y:.1f} Td ({pdf_text(text)}) Tj ET\n"

    def fill_rect_cmd(x, y, w, h, color):
        r, g, b = color
        return f"{r:.3f} {g:.3f} {b:.3f} rg\n{x:.1f} {y:.1f} {w:.1f} {h:.1f} re f\n0 0 0 rg\n"

    def line_cmd(x1, y1, x2, y2):
        return f"{x1:.1f} {y1:.1f} m {x2:.1f} {y2:.1f} l S\n"

    def rect_cmd(x, y, w, h):
        return f"{x:.1f} {y:.1f} {w:.1f} {h:.1f} re S\n"

    def wrap_text(text, max_chars=24, max_lines=2):
        text = str(text or "").strip()
        if not text:
            return []

        words = text.split()
        lines = []
        current = ""

        for word in words:
            candidate = word if not current else f"{current} {word}"
            if len(candidate) <= max_chars:
                current = candidate
            else:
                if current:
                    lines.append(current)
                current = word
                if len(lines) == max_lines - 1:
                    break

        if current and len(lines) < max_lines:
            lines.append(current)

        remaining_words = words[len(" ".join(lines).split()):]
        if remaining_words and lines:
            lines[-1] = (lines[-1][:max_chars - 3] + "...") if len(lines[-1]) > max_chars - 3 else (lines[-1] + "...")

        return lines[:max_lines]

    def time_label(period):
        settings_data = settings or {}
        start_time = settings_data.get('start_time', '09:00')
        period_duration = int(settings_data.get('period_duration', 60))
        try:
            hour, minute = [int(part) for part in start_time.split(':')[:2]]
        except Exception:
            hour, minute = 9, 0

        start_minutes = (hour * 60) + minute + ((period - 1) * period_duration)
        end_minutes = start_minutes + period_duration

        def fmt(total_minutes):
            return f"{(total_minutes // 60) % 24:02d}:{total_minutes % 60:02d}"

        return f"{fmt(start_minutes)} - {fmt(end_minutes)}"

    pages = []
    page_width = 1191
    page_height = 842
    margin = 42

    if not section_groups:
        section_groups = {("Timetable", "", "No Data"): []}

    for (semester_name, department_name, section_name), entries in sorted(section_groups.items()):
        periods = sorted({entry.period for entry in entries}) or list(range(1, 9))
        cell_map = {}
        for entry in entries:
            subject_name = entry.subject.name if entry.subject else entry.course.name if entry.course else "Unknown"
            teacher_name = entry.teacher.full_name if entry.teacher else "Unknown"
            room_name = entry.classroom.room_id if entry.classroom else "Unknown"
            cell_map[(entry.day, entry.period)] = f"{subject_name} | {teacher_name} | {room_name}"

        table_width = page_width - (margin * 2)
        first_col_width = 118
        day_col_width = (table_width - first_col_width) / max(len(working_days), 1)
        table_top = 688
        available_height = 560
        row_height = max(62, min(94, available_height / (len(periods) + 1)))
        table_height = row_height * (len(periods) + 1)
        table_bottom = table_top - table_height

        commands = []
        commands.append("0.978 0.984 1 rg\n")
        commands.append(f"0 0 {page_width} {page_height} re f\n")
        commands.append("0 0 0 RG\n0 0 0 rg\n")
        commands.append(fill_rect_cmd(margin, 730, table_width, 64, (0.231, 0.322, 0.627)))
        commands.append("1 1 1 rg\n")
        commands.append(text_cmd(margin + 22, 770, "Timetable", 24))
        title = f"{semester_name} - {department_name} - {section_name}".strip(" -")
        commands.append(text_cmd(margin + 22, 744, title, 13))
        commands.append(text_cmd(page_width - 212, 756, f"{len(entries)} classes scheduled", 12))
        commands.append("0 0 0 rg\n")

        x_positions = [margin, margin + first_col_width]
        for _ in working_days:
            x_positions.append(x_positions[-1] + day_col_width)

        commands.append(fill_rect_cmd(margin, table_top - row_height, table_width, row_height, (0.890, 0.910, 0.965)))
        for row_index in range(1, len(periods) + 1):
            if row_index % 2 == 0:
                commands.append(fill_rect_cmd(margin, table_top - ((row_index + 1) * row_height), table_width, row_height, (0.992, 0.995, 1)))

        commands.append("0.70 0.76 0.86 RG\n")
        commands.append(rect_cmd(margin, table_bottom, table_width, table_height))

        for x in x_positions:
            commands.append(line_cmd(x, table_bottom, x, table_top))

        for row_index in range(len(periods) + 2):
            y = table_top - (row_index * row_height)
            commands.append(line_cmd(margin, y, margin + table_width, y))

        commands.append(text_cmd(margin + 18, table_top - 36, "Time", 13))
        for index, day in enumerate(working_days):
            commands.append(text_cmd(x_positions[index + 1] + 14, table_top - 36, day, 13))

        for row_index, period in enumerate(periods, start=1):
            cell_top = table_top - (row_index * row_height)
            cell_bottom = cell_top - row_height
            text_top = cell_top - 18
            commands.append(text_cmd(margin + 12, cell_top - 34, time_label(period), 11))
            for day_index, day in enumerate(working_days):
                value = cell_map.get((day, period), "-")
                x = x_positions[day_index + 1] + 10
                if value == "-":
                    commands.append(text_cmd(x + (day_col_width / 2) - 4, cell_bottom + (row_height / 2), "-", 13))
                    continue

                parts = [part.strip() for part in value.split('|')]
                subject_lines = wrap_text(parts[0] if len(parts) > 0 else value, max_chars=24, max_lines=2)
                teacher_lines = wrap_text(parts[1] if len(parts) > 1 else "", max_chars=22, max_lines=1)
                room_lines = wrap_text(parts[2] if len(parts) > 2 else "", max_chars=12, max_lines=1)

                line_y = text_top
                for subject_line in subject_lines:
                    commands.append(text_cmd(x, line_y, subject_line, 10))
                    line_y -= 13

                for teacher_line in teacher_lines:
                    commands.append(text_cmd(x, line_y, teacher_line, 9))
                    line_y -= 12

                for room_line in room_lines:
                    commands.append(text_cmd(x, line_y, room_line, 9))

        pages.append("".join(commands))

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