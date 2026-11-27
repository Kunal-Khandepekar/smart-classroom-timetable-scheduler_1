import json
import time
from flask import Blueprint, session, jsonify, current_app, render_template_string
from models import (
    db, TimetableEntry, Teacher, Classroom, AppConfig,
    Exam, User, SecurityAuditLog
)
from sqlalchemy import func
from sqlalchemy.orm import joinedload
from security import role_required, get_client_ip

analytics_bp = Blueprint('analytics', __name__, url_prefix='/analytics')


SECURITY_ANALYTICS_TEMPLATE = """
{% extends "base.html" %}
{% block title %}Security & Integrity Monitor{% endblock %}
{% block header %}
<div>
    <h2 class="text-xl font-bold text-gray-800">Security &amp; Integrity Operations Center</h2>
    <p class="text-xs text-gray-500">Cryptographic verification, tamper-evident audit logs &amp; schedule conflict telemetry</p>
</div>
{% endblock %}

{% block content %}
<div class="space-y-6">
    <!-- Top Cryptographic & Security Status Cards -->
    <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        <div class="glass-card p-5">
            <div class="text-xs font-semibold uppercase tracking-wider text-gray-500">Audit Log Hash Chain</div>
            <div id="chain-status" class="mt-2 text-2xl font-extrabold text-emerald-600">Checking...</div>
            <div id="chain-detail" class="mt-1 text-xs text-gray-500">SHA-256 sequential hash verification</div>
        </div>
        <div class="glass-card p-5">
            <div class="text-xs font-semibold uppercase tracking-wider text-gray-500">Timetable HMAC Integrity</div>
            <div id="tt-hmac-status" class="mt-2 text-2xl font-extrabold text-indigo-600">Checking...</div>
            <div id="tt-hmac-detail" class="mt-1 text-xs text-gray-500">HMAC-SHA256 entry signatures</div>
        </div>
        <div class="glass-card p-5">
            <div class="text-xs font-semibold uppercase tracking-wider text-gray-500">Exam Schedule HMACs</div>
            <div id="exam-hmac-status" class="mt-2 text-2xl font-extrabold text-indigo-600">Checking...</div>
            <div id="exam-hmac-detail" class="mt-1 text-xs text-gray-500">Exam tamper detection</div>
        </div>
        <div class="glass-card p-5">
            <div class="text-xs font-semibold uppercase tracking-wider text-gray-500">Security Alerts (24h)</div>
            <div id="alert-count" class="mt-2 text-2xl font-extrabold text-amber-600">0</div>
            <div id="alert-detail" class="mt-1 text-xs text-gray-500">Failed logins, RBAC &amp; IDOR blocks</div>
        </div>
    </div>

    <!-- Action Bar -->
    <div class="glass-card p-4 flex flex-wrap items-center justify-between gap-4">
        <div>
            <h3 class="font-bold text-gray-800">Live Cryptographic Audit &amp; Conflict Controls</h3>
            <p class="text-xs text-gray-500">Re-verify database signatures or auto-resolve schedule collisions</p>
        </div>
        <div class="flex flex-wrap gap-3">
            <button onclick="loadTelemetry()" class="btn-primary px-4 py-2 rounded-lg text-sm font-semibold shadow">
                Run Integrity Verification
            </button>
            <button onclick="runAutoFix()" class="px-4 py-2 rounded-lg text-sm font-semibold bg-emerald-600 hover:bg-emerald-700 text-white shadow">
                Auto-Fix Schedule Conflicts (<span id="conflict-badge">0</span>)
            </button>
        </div>
    </div>

    <!-- Tamper-Evident Audit Trail Table -->
    <div class="glass-card overflow-hidden">
        <div class="px-6 py-4 border-b border-gray-200 flex items-center justify-between">
            <h3 class="font-bold text-gray-800">Tamper-Evident Security Audit Trail (SHA-256 Chained)</h3>
            <span class="text-xs text-gray-500">Latest 25 events</span>
        </div>
        <div class="overflow-x-auto">
            <table class="w-full text-left text-sm">
                <thead>
                    <tr>
                        <th class="px-4 py-3">ID</th>
                        <th class="px-4 py-3">Timestamp (UTC)</th>
                        <th class="px-4 py-3">Severity</th>
                        <th class="px-4 py-3">Action</th>
                        <th class="px-4 py-3">Actor / IP</th>
                        <th class="px-4 py-3">Details</th>
                        <th class="px-4 py-3">SHA-256 Entry Hash</th>
                    </tr>
                </thead>
                <tbody id="audit-log-body">
                    <tr><td colspan="7" class="px-4 py-6 text-center text-gray-500">Loading security logs...</td></tr>
                </tbody>
            </table>
        </div>
    </div>
</div>

<script>
function esc(val) {
    return String(val ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}

async function loadTelemetry() {
    try {
        const [secRes, perfRes] = await Promise.all([
            fetch('/analytics/security-telemetry'),
            fetch('/analytics/system-performance')
        ]);
        const sec = await secRes.json();
        const perf = await perfRes.json();

        const chainEl = document.getElementById('chain-status');
        chainEl.textContent = sec.audit_chain_valid ? 'INTACT' : 'TAMPERED (Row #' + sec.broken_log_id + ')';
        chainEl.className = 'mt-2 text-2xl font-extrabold ' + (sec.audit_chain_valid ? 'text-emerald-600' : 'text-red-600');

        const ttEl = document.getElementById('tt-hmac-status');
        ttEl.textContent = sec.timetable_tampered === 0 ? 'VERIFIED (' + sec.timetable_signed + ')' : 'COMPROMISED (' + sec.timetable_tampered + ')';
        ttEl.className = 'mt-2 text-2xl font-extrabold ' + (sec.timetable_tampered === 0 ? 'text-emerald-600' : 'text-red-600');

        const exEl = document.getElementById('exam-hmac-status');
        exEl.textContent = sec.exam_tampered === 0 ? 'VERIFIED (' + sec.exam_signed + ')' : 'COMPROMISED (' + sec.exam_tampered + ')';
        exEl.className = 'mt-2 text-2xl font-extrabold ' + (sec.exam_tampered === 0 ? 'text-emerald-600' : 'text-red-600');

        document.getElementById('alert-count').textContent = sec.warning_and_critical_count;
        document.getElementById('conflict-badge').textContent = perf.conflicts ?? 0;

        const tbody = document.getElementById('audit-log-body');
        if (!sec.logs || sec.logs.length === 0) {
            tbody.innerHTML = '<tr><td colspan="7" class="px-4 py-6 text-center text-gray-500">No audit records yet.</td></tr>';
            return;
        }

        tbody.innerHTML = sec.logs.map(log => {
            const badge = log.severity === 'CRITICAL'
                ? 'bg-red-100 text-red-700'
                : log.severity === 'WARNING'
                ? 'bg-amber-100 text-amber-700'
                : 'bg-blue-100 text-blue-700';
            return `<tr>
                <td class="px-4 py-3 font-mono text-xs">#${esc(log.id)}</td>
                <td class="px-4 py-3 text-xs">${esc(log.timestamp)}</td>
                <td class="px-4 py-3"><span class="px-2 py-0.5 rounded-full text-xs font-semibold ${badge}">${esc(log.severity)}</span></td>
                <td class="px-4 py-3 font-semibold text-xs">${esc(log.action)}</td>
                <td class="px-4 py-3 text-xs">${esc(log.username)} <span class="text-gray-400">(${esc(log.ip_address || 'local')})</span></td>
                <td class="px-4 py-3 text-xs">${esc(log.details)}</td>
                <td class="px-4 py-3 font-mono text-xs text-gray-500" title="${esc(log.entry_hash)}">${esc(log.entry_hash.slice(0, 16))}...</td>
            </tr>`;
        }).join('');
    } catch (err) {
        console.error(err);
    }
}

async function runAutoFix() {
    const res = await fetch('/analytics/auto-fix-conflicts', { method: 'POST' });
    const data = await res.json();
    alert(data.status === 'success'
        ? `Resolved ${data.moved} conflict(s). Remaining conflicts: ${data.remaining_conflicts}`
        : (data.message || 'Failed to resolve conflicts'));
    loadTelemetry();
}

document.addEventListener('DOMContentLoaded', loadTelemetry);
</script>
{% endblock %}
"""


@analytics_bp.route('/')
@role_required('admin')
def analytics_page():
    return render_template_string(SECURITY_ANALYTICS_TEMPLATE)


def detect_conflicts():
    teacher_conflicts = db.session.query(
        TimetableEntry.day,
        TimetableEntry.period,
        TimetableEntry.teacher_id,
        func.count(TimetableEntry.id)
    ).group_by(
        TimetableEntry.day,
        TimetableEntry.period,
        TimetableEntry.teacher_id
    ).having(func.count(TimetableEntry.id) > 1).count()

    classroom_conflicts = db.session.query(
        TimetableEntry.day,
        TimetableEntry.period,
        TimetableEntry.classroom_id,
        func.count(TimetableEntry.id)
    ).group_by(
        TimetableEntry.day,
        TimetableEntry.period,
        TimetableEntry.classroom_id
    ).having(func.count(TimetableEntry.id) > 1).count()

    section_conflicts = db.session.query(
        TimetableEntry.day,
        TimetableEntry.period,
        TimetableEntry.section_id,
        func.count(TimetableEntry.id)
    ).group_by(
        TimetableEntry.day,
        TimetableEntry.period,
        TimetableEntry.section_id
    ).having(func.count(TimetableEntry.id) > 1).count()

    return teacher_conflicts + classroom_conflicts + section_conflicts


def get_conflict_details():
    conflict_rows = []

    def build_conflict_rows(conflict_type, grouped_rows, field_name):
        for grouped in grouped_rows:
            entries = TimetableEntry.query.options(
                joinedload(TimetableEntry.teacher),
                joinedload(TimetableEntry.classroom),
                joinedload(TimetableEntry.section),
                joinedload(TimetableEntry.subject),
                joinedload(TimetableEntry.course)
            ).filter_by(
                day=grouped.day,
                period=grouped.period,
                **{field_name: getattr(grouped, field_name)}
            ).all()

            entity_label = "Unknown"
            if conflict_type == 'teacher':
                entity_label = entries[0].teacher.full_name if entries and entries[0].teacher else "Unknown Teacher"
            elif conflict_type == 'classroom':
                entity_label = entries[0].classroom.room_id if entries and entries[0].classroom else "Unknown Classroom"
            elif conflict_type == 'section':
                entity_label = entries[0].section.name if entries and entries[0].section else "Unknown Section"

            conflict_rows.append({
                'type': conflict_type,
                'day': grouped.day,
                'period': grouped.period,
                'entity': entity_label,
                'count': grouped.entry_count,
                'entries': [
                    {
                        'section': entry.section.name if entry.section else 'Unknown Section',
                        'teacher': entry.teacher.full_name if entry.teacher else 'Unknown Teacher',
                        'classroom': entry.classroom.room_id if entry.classroom else 'Unknown Classroom',
                        'subject': entry.subject.name if entry.subject else entry.course.name if entry.course else 'Unknown Subject'
                    }
                    for entry in entries
                ]
            })

    teacher_conflicts = db.session.query(
        TimetableEntry.day,
        TimetableEntry.period,
        TimetableEntry.teacher_id,
        func.count(TimetableEntry.id).label('entry_count')
    ).group_by(
        TimetableEntry.day,
        TimetableEntry.period,
        TimetableEntry.teacher_id
    ).having(func.count(TimetableEntry.id) > 1).all()

    classroom_conflicts = db.session.query(
        TimetableEntry.day,
        TimetableEntry.period,
        TimetableEntry.classroom_id,
        func.count(TimetableEntry.id).label('entry_count')
    ).group_by(
        TimetableEntry.day,
        TimetableEntry.period,
        TimetableEntry.classroom_id
    ).having(func.count(TimetableEntry.id) > 1).all()

    section_conflicts = db.session.query(
        TimetableEntry.day,
        TimetableEntry.period,
        TimetableEntry.section_id,
        func.count(TimetableEntry.id).label('entry_count')
    ).group_by(
        TimetableEntry.day,
        TimetableEntry.period,
        TimetableEntry.section_id
    ).having(func.count(TimetableEntry.id) > 1).all()

    build_conflict_rows('teacher', teacher_conflicts, 'teacher_id')
    build_conflict_rows('classroom', classroom_conflicts, 'classroom_id')
    build_conflict_rows('section', section_conflicts, 'section_id')

    conflict_rows.sort(key=lambda item: (item['day'], item['period'], item['type'], item['entity']))
    return conflict_rows


def get_working_days():
    config = AppConfig.query.filter_by(key='working_days').first()
    if not config:
        return ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday']

    raw_value = config.value
    if raw_value.startswith('['):
        try:
            return json.loads(raw_value)
        except Exception:
            pass

    return ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday']


def get_period_count():
    start_config = AppConfig.query.filter_by(key='start_time').first()
    end_config = AppConfig.query.filter_by(key='end_time').first()
    duration_config = AppConfig.query.filter_by(key='period_duration').first()
    breaks_config = AppConfig.query.filter_by(key='breaks').first()

    if not start_config or not end_config or not duration_config:
        max_period = db.session.query(func.max(TimetableEntry.period)).scalar()
        return max_period or 8

    try:
        start_hour, start_minute = [int(part) for part in start_config.value.split(':')[:2]]
        end_hour, end_minute = [int(part) for part in end_config.value.split(':')[:2]]
        duration = int(duration_config.value)
        total_minutes = ((end_hour * 60) + end_minute) - ((start_hour * 60) + start_minute)

        break_minutes = 0
        if breaks_config and breaks_config.value:
            for item in json.loads(breaks_config.value):
                b_start = item.get('start_time') or item.get('start', '00:00')
                b_end = item.get('end_time') or item.get('end', '00:00')
                break_start_hour, break_start_minute = [int(part) for part in b_start.split(':')[:2]]
                break_end_hour, break_end_minute = [int(part) for part in b_end.split(':')[:2]]
                break_minutes += ((break_end_hour * 60) + break_end_minute) - ((break_start_hour * 60) + break_start_minute)

        usable_minutes = max(total_minutes - break_minutes, duration)
        return max(1, usable_minutes // duration)
    except Exception:
        max_period = db.session.query(func.max(TimetableEntry.period)).scalar()
        return max_period or 8


def auto_fix_conflicts():
    secret_key = current_app.config['INTEGRITY_SECRET']
    entries = TimetableEntry.query.order_by(TimetableEntry.id).all()
    classrooms = Classroom.query.order_by(Classroom.id).all()
    classroom_ids = [room.id for room in classrooms]
    working_days = get_working_days()
    day_order = {day: index for index, day in enumerate(working_days)}
    period_count = get_period_count()

    def slot_key(entry):
        return (entry.day, entry.period)

    teacher_slots = {}
    classroom_slots = {}
    section_slots = {}

    moved_entries = []
    unresolved_entries = []

    ordered_entries = sorted(
        entries,
        key=lambda item: (
            day_order.get(item.day, len(working_days)),
            item.period,
            item.id
        )
    )

    def slot_available(day, period, teacher_id, classroom_id, section_id):
        key = (day, period)
        return (
            key not in teacher_slots.get(teacher_id, set()) and
            key not in classroom_slots.get(classroom_id, set()) and
            key not in section_slots.get(section_id, set())
        )

    def reserve(entry):
        key = slot_key(entry)
        teacher_slots.setdefault(entry.teacher_id, set()).add(key)
        classroom_slots.setdefault(entry.classroom_id, set()).add(key)
        section_slots.setdefault(entry.section_id, set()).add(key)

    def candidate_slots(original_entry):
        same_day = [(original_entry.day, period) for period in range(1, period_count + 1)]
        other_days = [
            (day, period)
            for day in working_days
            if day != original_entry.day
            for period in range(1, period_count + 1)
        ]
        original_slot = (original_entry.day, original_entry.period)
        return [slot for slot in same_day + other_days if slot != original_slot]

    for entry in ordered_entries:
        if slot_available(entry.day, entry.period, entry.teacher_id, entry.classroom_id, entry.section_id):
            reserve(entry)
            continue

        moved = False
        for day, period in candidate_slots(entry):
            preferred_classrooms = [entry.classroom_id] + [room_id for room_id in classroom_ids if room_id != entry.classroom_id]
            for classroom_id in preferred_classrooms:
                if slot_available(day, period, entry.teacher_id, classroom_id, entry.section_id):
                    original = {'day': entry.day, 'period': entry.period, 'classroom_id': entry.classroom_id}
                    entry.day = day
                    entry.period = period
                    entry.classroom_id = classroom_id
                    entry.sign(secret_key)  # Re-sign modified entry so HMAC stays valid
                    reserve(entry)
                    moved_entries.append({
                        'entry_id': entry.id,
                        'from_day': original['day'],
                        'from_period': original['period'],
                        'to_day': day,
                        'to_period': period,
                        'from_classroom_id': original['classroom_id'],
                        'to_classroom_id': classroom_id
                    })
                    moved = True
                    break
            if moved:
                break

        if not moved:
            unresolved_entries.append(entry.id)

    db.session.commit()
    return {
        'moved': len(moved_entries),
        'unresolved': len(unresolved_entries),
        'remaining_conflicts': detect_conflicts(),
        'changes': moved_entries[:25]
    }


@analytics_bp.route('/security-telemetry')
@role_required('admin')
def security_telemetry():
    """Live cryptographic verification & security log endpoint for the SOC dashboard."""
    secret_key = current_app.config['INTEGRITY_SECRET']
    chain_valid, broken_log_id = SecurityAuditLog.verify_chain()

    tt_entries = TimetableEntry.query.all()
    tt_signed = sum(1 for e in tt_entries if e.integrity_hmac)
    tt_tampered = sum(1 for e in tt_entries if e.integrity_hmac and not e.verify_integrity(secret_key))

    exams = Exam.query.all()
    exam_signed = sum(1 for ex in exams if ex.integrity_hmac)
    exam_tampered = sum(1 for ex in exams if ex.integrity_hmac and not ex.verify_integrity(secret_key))

    warning_critical = SecurityAuditLog.query.filter(
        SecurityAuditLog.severity.in_(['WARNING', 'CRITICAL'])
    ).count()

    recent_logs = SecurityAuditLog.query.order_by(SecurityAuditLog.id.desc()).limit(25).all()

    return jsonify({
        'audit_chain_valid': chain_valid,
        'broken_log_id': broken_log_id,
        'timetable_signed': tt_signed,
        'timetable_tampered': tt_tampered,
        'exam_signed': exam_signed,
        'exam_tampered': exam_tampered,
        'warning_and_critical_count': warning_critical,
        'logs': [
            {
                'id': log.id,
                'timestamp': log.timestamp.isoformat() if log.timestamp else '',
                'severity': log.severity,
                'action': log.action,
                'username': log.username or 'anonymous',
                'ip_address': log.ip_address,
                'details': log.details,
                'entry_hash': log.entry_hash
            }
            for log in recent_logs
        ]
    })


@analytics_bp.route('/system-performance')
@role_required('admin')
def system_performance():
    start_time = time.time()

    total_classes = TimetableEntry.query.count()
    total_teachers = Teacher.query.count()
    total_classrooms = Classroom.query.count()
    avg_load = total_classes / total_teachers if total_teachers else 0
    conflicts = detect_conflicts()
    response_time = round(time.time() - start_time, 4)

    return jsonify({
        "total_classes": total_classes,
        "total_teachers": total_teachers,
        "total_classrooms": total_classrooms,
        "avg_teacher_load": round(avg_load, 2),
        "conflicts": conflicts,
        "response_time": response_time
    })


@analytics_bp.route('/conflict-details')
@role_required('admin')
def conflict_details():
    return jsonify({
        "conflicts": get_conflict_details()
    })


@analytics_bp.route('/auto-fix-conflicts', methods=['POST'])
@role_required('admin')
def auto_fix_conflicts_route():
    actor = User.query.get(session['user_id'])
    try:
        result = auto_fix_conflicts()
        SecurityAuditLog.log_event(
            action='CONFLICTS_AUTO_RESOLVED',
            details=f"Moved {result['moved']} timetable entries and re-signed HMACs (remaining conflicts: {result['remaining_conflicts']})",
            user=actor,
            ip_address=get_client_ip(),
            severity='INFO'
        )
        return jsonify({
            "status": "success",
            **result
        })
    except Exception as e:
        db.session.rollback()
        current_app.logger.error(f"Auto-fix conflicts error: {e}")
        return jsonify({
            "status": "error",
            "message": "Failed to auto-resolve conflicts."
        }), 500