import hashlib
import hmac
import math
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from flask import (
    Blueprint, render_template, request, jsonify,
    session, current_app, g, make_response
)
from itsdangerous import URLSafeSerializer, BadSignature
from sqlalchemy.orm import joinedload

from extensions import db, limiter
from models import (
    User, StudentSection, Semester, Department, SchoolGroup, Grade,
    TimetableEntry, AttendanceSession, AttendanceRecord, SecurityAuditLog
)
from security import login_required, role_required, get_client_ip
from utils import validate_json_request, log_activity

attendance_bp = Blueprint('attendance', __name__, url_prefix='/attendance')

EARTH_RADIUS_METERS = 6371000.0
MAX_ACCEPTABLE_GPS_ACCURACY = 500.0
DEVICE_COOKIE_NAME = 'att_device_token'


def _device_serializer() -> URLSafeSerializer:
    return URLSafeSerializer(current_app.config['SECRET_KEY'], salt='anti-proxy-device-binding')


def resolve_device_token() -> tuple[str, str]:
    """
    Reads & verifies the signed HttpOnly device cookie.
    Returns (raw_device_uuid, signed_cookie_value).
    """
    raw_cookie = request.cookies.get(DEVICE_COOKIE_NAME)
    serializer = _device_serializer()
    if raw_cookie:
        try:
            device_uuid = serializer.loads(raw_cookie)
            if isinstance(device_uuid, str) and len(device_uuid) == 32:
                return device_uuid, raw_cookie
        except BadSignature:
            pass

    new_uuid = uuid.uuid4().hex
    return new_uuid, serializer.dumps(new_uuid)


def attach_device_cookie(response, signed_token: str):
    """Attaches a persistent HttpOnly anti-proxy device cookie to the HTTP response."""
    response.set_cookie(
        DEVICE_COOKIE_NAME,
        signed_token,
        max_age=60 * 60 * 24 * 365,  # 1 year
        httponly=True,
        samesite='Lax',
        secure=current_app.config.get('SESSION_COOKIE_SECURE', False)
    )
    return response


def haversine_distance_meters(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Calculates great-circle distance in meters between two GPS coordinates."""
    phi1 = math.radians(lat1)
    phi2 = math.radians(lat2)
    d_phi = math.radians(lat2 - lat1)
    d_lambda = math.radians(lon2 - lon1)

    a = (
        math.sin(d_phi / 2.0) ** 2
        + math.cos(phi1) * math.cos(phi2) * (math.sin(d_lambda / 2.0) ** 2)
    )
    c = 2.0 * math.atan2(math.sqrt(a), math.sqrt(1.0 - a))
    return EARTH_RADIUS_METERS * c


def generate_secure_otp(length: int = 6) -> str:
    """Generates a cryptographically secure uppercase alphanumeric code."""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return ''.join(secrets.choice(alphabet) for _ in range(length))


def validate_coordinates(lat, lng) -> tuple[bool, float, float]:
    try:
        lat_f = float(lat)
        lng_f = float(lng)
        if not (-90.0 <= lat_f <= 90.0 and -180.0 <= lng_f <= 180.0):
            return False, 0.0, 0.0
        return True, round(lat_f, 6), round(lng_f, 6)
    except (TypeError, ValueError):
        return False, 0.0, 0.0


def build_structure_hierarchy(app_mode: str) -> list[dict]:
    """Builds Semester -> Department -> Section (or Group -> Grade -> Section) tree."""
    if app_mode == 'school':
        groups = SchoolGroup.query.options(
            joinedload(SchoolGroup.grades).joinedload(Grade.sections)
        ).order_by(SchoolGroup.name).all()
        return [
            {
                'id': grp.id,
                'name': grp.name,
                'children': [
                    {
                        'id': grd.id,
                        'name': grd.name,
                        'sections': [
                            {'id': sec.id, 'name': sec.name}
                            for sec in sorted(grd.sections, key=lambda s: s.name)
                        ]
                    }
                    for grd in sorted(grp.grades, key=lambda item: item.name)
                ]
            }
            for grp in groups
        ]

    semesters = Semester.query.options(
        joinedload(Semester.departments).joinedload(Department.sections)
    ).order_by(Semester.name).all()
    return [
        {
            'id': sem.id,
            'name': sem.name,
            'children': [
                {
                    'id': dept.id,
                    'name': dept.name,
                    'sections': [
                        {'id': sec.id, 'name': sec.name}
                        for sec in sorted(dept.sections, key=lambda s: s.name)
                    ]
                }
                for dept in sorted(sem.departments, key=lambda d: d.name)
            ]
        }
        for sem in semesters
    ]


@attendance_bp.route('/')
@role_required('admin', 'teacher', 'student')
def attendance_page():
    """Renders role-specific Smart Attendance page and binds device cookie."""
    role = session.get('role')
    app_mode = getattr(g, 'app_mode', 'college')
    hierarchy_data = build_structure_hierarchy(app_mode) if role in ('admin', 'teacher') else []

    _, signed_token = resolve_device_token()
    resp = make_response(render_template(
        'attendance.html',
        role=role,
        app_mode=app_mode,
        hierarchy_data=hierarchy_data
    ))
    return attach_device_cookie(resp, signed_token)


@attendance_bp.route('/api/generate-code', methods=['POST'])
@role_required('admin', 'teacher')
def generate_attendance_code():
    """Admin or Teacher generates a time-bound, geofenced OTP for a selected Section."""
    actor = User.query.get(session['user_id'])
    data, error_response, status_code = validate_json_request()
    if error_response:
        return error_response, status_code

    try:
        section_id = int(data.get('section_id', 0))
        duration_minutes = int(data.get('duration_minutes', 0))
        duration_seconds = int(data.get('duration_seconds', 0))
        radius_meters = int(data.get('radius_meters', 50))

        if not section_id:
            return jsonify({'success': False, 'message': 'Please select Semester, Department, and Section.'}), 400
        if duration_minutes < 0 or not (0 <= duration_seconds <= 59):
            return jsonify({
                'success': False,
                'message': 'Minutes must be 0 or higher, and seconds must be between 0 and 59.'
            }), 400

        total_seconds = (duration_minutes * 60) + duration_seconds
        if not (5 <= total_seconds <= 3600):
            return jsonify({
                'success': False,
                'message': 'Validity must be between 5 seconds and 60 minutes.'
            }), 400
        if not (5 <= radius_meters <= 500):
            return jsonify({'success': False, 'message': 'Geofence radius must be between 5 and 500 meters.'}), 400

        section = StudentSection.query.options(
            joinedload(StudentSection.department).joinedload(Department.semester),
            joinedload(StudentSection.grade).joinedload(Grade.group)
        ).get(section_id)
        if not section:
            return jsonify({'success': False, 'message': 'Selected section not found.'}), 404

        entry_query = TimetableEntry.query.options(
            joinedload(TimetableEntry.classroom),
            joinedload(TimetableEntry.subject),
            joinedload(TimetableEntry.course),
            joinedload(TimetableEntry.section)
        ).filter_by(section_id=section.id)

        if actor.role == 'teacher' and actor.teacher:
            entry_query = entry_query.filter_by(teacher_id=actor.teacher.id)

        today_name = datetime.now().strftime('%A')
        entry = entry_query.filter_by(day=today_name).order_by(TimetableEntry.period.asc()).first()
        if not entry:
            entry = entry_query.order_by(TimetableEntry.id.asc()).first()

        if not entry:
            msg = (
                'You have no scheduled classes for this section.'
                if actor.role == 'teacher'
                else 'No timetable classes scheduled for this section yet. Generate a timetable first.'
            )
            return jsonify({'success': False, 'message': msg}), 400

        if entry.classroom and entry.classroom.latitude is not None and entry.classroom.longitude is not None:
            center_lat = round(entry.classroom.latitude, 6)
            center_lng = round(entry.classroom.longitude, 6)
        else:
            valid_gps, center_lat, center_lng = validate_coordinates(data.get('latitude'), data.get('longitude'))
            if not valid_gps:
                return jsonify({
                    'success': False,
                    'message': 'Location access is required to anchor the classroom geofence.'
                }), 400

        section_entry_ids = [
            e_id for (e_id,) in db.session.query(TimetableEntry.id).filter_by(section_id=section.id).all()
        ]
        if section_entry_ids:
            AttendanceSession.query.filter(
                AttendanceSession.entry_id.in_(section_entry_ids),
                AttendanceSession.is_active.is_(True)
            ).update({'is_active': False}, synchronize_session=False)

        otp_code = generate_secure_otp(6)
        while AttendanceSession.query.filter_by(otp_code=otp_code, is_active=True).first():
            otp_code = generate_secure_otp(6)

        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(seconds=total_seconds)

        new_session = AttendanceSession(
            entry_id=entry.id,
            created_by=actor.id,
            otp_code=otp_code,
            latitude=center_lat,
            longitude=center_lng,
            radius_meters=radius_meters,
            created_at=now,
            expires_at=expires_at,
            is_active=True
        )
        db.session.add(new_session)
        db.session.commit()

        sem_label = (
            section.department.semester.name if section.department and section.department.semester
            else section.grade.group.name if section.grade and section.grade.group
            else ""
        )
        dept_label = (
            section.department.name if section.department
            else section.grade.name if section.grade
            else ""
        )
        subj_label = (
            entry.subject.name if entry.subject
            else entry.course.name if entry.course
            else "Class"
        )
        room_label = entry.classroom.room_id if entry.classroom else "N/A"
        full_label = f"{sem_label} • {dept_label} • {section.name} ({subj_label} - Room {room_label})".strip(" •")

        log_activity('info', f"Attendance OTP generated for {full_label}.")
        SecurityAuditLog.log_event(
            action='ATTENDANCE_OTP_GENERATED',
            details=f"Generated geofenced OTP for '{full_label}', radius={radius_meters}m, valid={duration_minutes}m {duration_seconds}s",
            user=actor,
            ip_address=get_client_ip(),
            severity='INFO'
        )

        return jsonify({
            'success': True,
            'session_id': new_session.id,
            'otp_code': otp_code,
            'expires_at': expires_at.isoformat(),
            'radius_meters': radius_meters,
            'latitude': center_lat,
            'longitude': center_lng,
            'class_label': full_label
        })

    except Exception as e:
        db.session.rollback()
        current_app.logger.error(f"Error generating attendance code: {e}")
        return jsonify({'success': False, 'message': 'Failed to generate attendance code.'}), 500


@attendance_bp.route('/api/close-session/<int:session_id>', methods=['POST'])
@role_required('admin', 'teacher')
def close_attendance_session(session_id):
    """Manually closes an active attendance session."""
    actor = User.query.get(session['user_id'])
    att_session = AttendanceSession.query.get_or_404(session_id)

    if actor.role == 'teacher' and att_session.created_by != actor.id:
        return jsonify({'success': False, 'message': 'Access denied.'}), 403

    att_session.is_active = False
    db.session.commit()

    SecurityAuditLog.log_event(
        action='ATTENDANCE_SESSION_CLOSED',
        details=f"Closed attendance session #{att_session.id}",
        user=actor,
        ip_address=get_client_ip(),
        severity='INFO'
    )
    return jsonify({'success': True, 'message': 'Attendance session closed.'})


@attendance_bp.route('/api/mark', methods=['POST'])
@role_required('student')
@limiter.limit("15 per minute")
def mark_student_attendance():
    """
    Student submits OTP + live GPS + Device Fingerprint.
    Enforces: OTP validity, Section enrollment, Geofence radius, AND 1-Device = 1-Student binding.
    """
    actor = User.query.get(session['user_id'])
    student = actor.student if actor else None
    client_ip = get_client_ip()
    secret_key = current_app.config['INTEGRITY_SECRET']

    if not student:
        return jsonify({'success': False, 'message': 'Student profile not found.'}), 404

    data, error_response, status_code = validate_json_request()
    if error_response:
        return error_response, status_code

    submitted_code = (data.get('code') or '').strip().upper()
    if not submitted_code or len(submitted_code) != 6:
        return jsonify({'success': False, 'message': 'Enter a valid 6-character attendance code.'}), 400

    # --- 1. Validate & Hash Device Identifiers (HttpOnly Cookie + Hardware Fingerprint) ---
    raw_hw_fp = (data.get('device_fingerprint') or '').strip()
    if len(raw_hw_fp) < 16:
        return jsonify({'success': False, 'message': 'Device verification failed. Refresh the page and try again.'}), 400

    raw_device_uuid, signed_cookie_token = resolve_device_token()
    device_cookie_hash = hmac.new(
        secret_key.encode('utf-8'),
        raw_device_uuid.encode('utf-8'),
        hashlib.sha256
    ).hexdigest()

    hw_fp_hash = hmac.new(
        secret_key.encode('utf-8'),
        raw_hw_fp.encode('utf-8'),
        hashlib.sha256
    ).hexdigest()

    def json_with_device_cookie(payload: dict, code: int = 200):
        resp = make_response(jsonify(payload), code)
        return attach_device_cookie(resp, signed_cookie_token)

    # --- 2. Validate GPS & Accuracy ---
    valid_gps, stu_lat, stu_lng = validate_coordinates(data.get('latitude'), data.get('longitude'))
    if not valid_gps:
        return json_with_device_cookie(
            {'success': False, 'message': 'Valid GPS coordinates are required. Enable location permission.'},
            400
        )

    try:
        accuracy = float(data.get('accuracy', 0))
        if accuracy > MAX_ACCEPTABLE_GPS_ACCURACY:
            SecurityAuditLog.log_event(
                action='LOW_GPS_ACCURACY_REJECTED',
                details=f"Student '{actor.username}' rejected due to low GPS accuracy ({round(accuracy, 1)}m)",
                user=actor,
                ip_address=client_ip,
                severity='WARNING'
            )
            return json_with_device_cookie({
                'success': False,
                'message': f'GPS signal too weak/inaccurate ({int(accuracy)}m). Move near a window or enable High Accuracy GPS.'
            }, 400)
    except (TypeError, ValueError):
        pass

    # --- 3. Match Active OTP Session ---
    active_sessions = AttendanceSession.query.options(
        joinedload(AttendanceSession.entry).joinedload(TimetableEntry.subject),
        joinedload(AttendanceSession.entry).joinedload(TimetableEntry.course),
        joinedload(AttendanceSession.entry).joinedload(TimetableEntry.classroom)
    ).filter_by(is_active=True).all()

    matched_session = None
    for s in active_sessions:
        if hmac.compare_digest(s.otp_code, submitted_code):
            matched_session = s
            break

    if not matched_session:
        SecurityAuditLog.log_event(
            action='INVALID_ATTENDANCE_OTP',
            details=f"Student '{actor.username}' submitted invalid/inactive OTP '{submitted_code}'",
            user=actor,
            ip_address=client_ip,
            severity='WARNING'
        )
        return json_with_device_cookie({'success': False, 'message': 'Invalid or inactive attendance code.'}, 400)

    if matched_session.is_expired():
        matched_session.is_active = False
        db.session.commit()
        return json_with_device_cookie({'success': False, 'message': 'This attendance code has expired.'}, 400)

    # --- 4. Verify Student Belongs to Class Section ---
    entry = matched_session.entry
    if not student.section_id or student.section_id != entry.section_id:
        SecurityAuditLog.log_event(
            action='PROXY_SECTION_MISMATCH',
            details=f"Student '{actor.username}' (Section {student.section_id}) tried marking attendance for Section {entry.section_id}",
            user=actor,
            ip_address=client_ip,
            severity='WARNING'
        )
        return json_with_device_cookie(
            {'success': False, 'message': 'Access denied: you are not enrolled in this section/batch.'},
            403
        )

    # --- 5. Prevent Duplicate Submission by Same Student ---
    existing_record = AttendanceRecord.query.filter_by(
        session_id=matched_session.id,
        student_id=student.id
    ).first()
    if existing_record:
        return json_with_device_cookie(
            {'success': False, 'message': 'Your attendance is already marked for this session.'},
            409
        )

    # --- 6. ANTI-PROXY DEVICE BINDING CHECK (1 Device = 1 Student per Session) ---
    # Layer A: Check if the same HttpOnly Device Cookie was already used by another student
    cookie_collision = AttendanceRecord.query.options(
        joinedload(AttendanceRecord.student)
    ).filter(
        AttendanceRecord.session_id == matched_session.id,
        AttendanceRecord.device_hash == device_cookie_hash,
        AttendanceRecord.student_id != student.id
    ).first()

    if cookie_collision:
        orig_name = cookie_collision.student.full_name if cookie_collision.student else f"Student #{cookie_collision.student_id}"
        SecurityAuditLog.log_event(
            action='PROXY_DEVICE_COOKIE_REUSE',
            details=(
                f"Anti-Proxy Blocked: '{actor.username}' attempted attendance using device already bound to "
                f"'{orig_name}' in Session #{matched_session.id}"
            ),
            user=actor,
            ip_address=client_ip,
            severity='CRITICAL'
        )
        return json_with_device_cookie({
            'success': False,
            'message': (
                f'Proxy attempt blocked! This device has already been used by another student '
                f'({orig_name}) for this session. Only 1 student per device is permitted.'
            )
        }, 403)

    # Layer B: Check if the same Hardware/Canvas Fingerprint was used (blocks Incognito / 2nd browser)
    hw_collision = AttendanceRecord.query.options(
        joinedload(AttendanceRecord.student)
    ).filter(
        AttendanceRecord.session_id == matched_session.id,
        AttendanceRecord.hw_fingerprint_hash == hw_fp_hash,
        AttendanceRecord.student_id != student.id
    ).first()

    if hw_collision:
        orig_name = hw_collision.student.full_name if hw_collision.student else f"Student #{hw_collision.student_id}"
        SecurityAuditLog.log_event(
            action='PROXY_INCOGNITO_FINGERPRINT_REUSE',
            details=(
                f"Anti-Proxy Incognito/Multi-Browser Blocked: '{actor.username}' matched hardware fingerprint "
                f"of '{orig_name}' in Session #{matched_session.id}"
            ),
            user=actor,
            ip_address=client_ip,
            severity='CRITICAL'
        )
        return json_with_device_cookie({
            'success': False,
            'message': (
                f'Proxy attempt blocked! Hardware fingerprint matches a device already used by '
                f'{orig_name} in this session (Incognito / multi-browser proxy prevented).'
            )
        }, 403)

    # --- 7. Geofence Radius Check (Haversine Formula) ---
    distance = round(
        haversine_distance_meters(
            matched_session.latitude,
            matched_session.longitude,
            stu_lat,
            stu_lng
        ),
        2
    )

    if distance > matched_session.radius_meters:
        SecurityAuditLog.log_event(
            action='GEOFENCE_VIOLATION',
            details=(
                f"Blocked out-of-range attendance for '{actor.username}': "
                f"distance={distance}m > allowed={matched_session.radius_meters}m "
                f"(Session #{matched_session.id})"
            ),
            user=actor,
            ip_address=client_ip,
            severity='WARNING'
        )
        return json_with_device_cookie({
            'success': False,
            'message': (
                f'Outside classroom geofence! You are {distance}m away from the classroom '
                f'(maximum allowed radius: {matched_session.radius_meters}m).'
            ),
            'distance_meters': distance,
            'allowed_radius': matched_session.radius_meters
        }, 403)

    # --- 8. Save & Cryptographically Sign AttendanceRecord ---
    today = datetime.now(timezone.utc).date()
    record = AttendanceRecord(
        session_id=matched_session.id,
        student_id=student.id,
        entry_id=entry.id,
        date=today,
        status='Present',
        student_lat=stu_lat,
        student_lng=stu_lng,
        distance_meters=distance,
        ip_address=client_ip,
        device_hash=device_cookie_hash,
        hw_fingerprint_hash=hw_fp_hash
    )
    record.sign(secret_key)

    db.session.add(record)
    db.session.commit()

    subject_name = entry.subject.name if entry.subject else entry.course.name if entry.course else "Class"
    SecurityAuditLog.log_event(
        action='ATTENDANCE_MARKED',
        details=(
            f"Student '{actor.username}' marked Present for '{subject_name}' "
            f"(Device {device_cookie_hash[:10]}..., HMAC signed)"
        ),
        user=actor,
        ip_address=client_ip,
        severity='INFO'
    )

    return json_with_device_cookie({
        'success': True,
        'message': f'Attendance marked successfully for {subject_name}!',
        'distance_meters': distance,
        'subject': subject_name
    })


@attendance_bp.route('/api/records', methods=['GET'])
@login_required
def get_attendance_records():
    """Returns active session + device-bound, HMAC-signed attendance logs."""
    role = session.get('role')
    actor = User.query.get(session['user_id'])
    secret_key = current_app.config['INTEGRITY_SECRET']

    records_query = AttendanceRecord.query.options(
        joinedload(AttendanceRecord.student),
        joinedload(AttendanceRecord.entry).joinedload(TimetableEntry.subject),
        joinedload(AttendanceRecord.entry).joinedload(TimetableEntry.course),
        joinedload(AttendanceRecord.entry).joinedload(TimetableEntry.section),
        joinedload(AttendanceRecord.entry).joinedload(TimetableEntry.classroom)
    ).order_by(AttendanceRecord.id.desc())

    active_session_data = None

    if role == 'student':
        student = actor.student if actor else None
        if not student:
            return jsonify({'records': []})
        records_query = records_query.filter_by(student_id=student.id)
    else:
        if role == 'teacher' and actor and actor.teacher:
            records_query = records_query.join(TimetableEntry).filter(
                TimetableEntry.teacher_id == actor.teacher.id
            )

        active_sess = AttendanceSession.query.filter_by(
            created_by=actor.id,
            is_active=True
        ).order_by(AttendanceSession.id.desc()).first()

        if active_sess and not active_sess.is_expired():
            entry = active_sess.entry
            class_label = (
                entry.subject.name if entry and entry.subject
                else entry.course.name if entry and entry.course
                else "Class"
            )
            sec_label = entry.section.name if entry and entry.section else ""
            active_session_data = {
                'session_id': active_sess.id,
                'otp_code': active_sess.otp_code,
                'expires_at': active_sess.expires_at.isoformat(),
                'radius_meters': active_sess.radius_meters,
                'latitude': active_sess.latitude,
                'longitude': active_sess.longitude,
                'class_label': f"{class_label} ({sec_label})"
            }

    records = records_query.limit(50).all()
    output = []
    for r in records:
        subject_name = (
            r.entry.subject.name if r.entry and r.entry.subject
            else r.entry.course.name if r.entry and r.entry.course
            else "N/A"
        )
        section_name = r.entry.section.name if r.entry and r.entry.section else "N/A"
        room_name = r.entry.classroom.room_id if r.entry and r.entry.classroom else "N/A"
        is_verified = r.verify_integrity(secret_key) if r.integrity_hmac else None

        output.append({
            'id': r.id,
            'student_name': r.student.full_name if r.student else 'Unknown',
            'section': section_name,
            'subject': subject_name,
            'room': room_name,
            'date': r.date.isoformat() if r.date else '',
            'marked_at': r.marked_at.strftime('%H:%M:%S UTC') if r.marked_at else '',
            'status': r.status,
            'distance_meters': r.distance_meters,
            'device_id': f"{r.device_hash[:10]}..." if r.device_hash else 'N/A',
            'integrity_verified': is_verified
        })

    return jsonify({
        'active_session': active_session_data,
        'records': output
    })