import hashlib
import hmac
import json
import os
from datetime import datetime, timedelta, timezone
from sqlalchemy import Text, ForeignKey
from sqlalchemy.orm import relationship
from sqlalchemy.types import TypeDecorator
from werkzeug.security import generate_password_hash, check_password_hash
from extensions import db


# --- Custom JSON Type for SQLite ---
class JsonEncodedDict(TypeDecorator):
    """Enables JSON storage by encoding and decoding on the fly."""
    impl = Text
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        return json.dumps(value)

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        return json.loads(value)


# Use JsonEncodedDict for SQLite, and native JSON for others.
db_url = os.getenv('DATABASE_URL', 'sqlite:///timetable.db')
json_type = JsonEncodedDict if 'sqlite' in db_url else db.JSON


# --- Association Tables for Many-to-Many Relationships ---
teacher_school_subjects_association = db.Table(
    'teacher_school_subjects',
    db.Column('teacher_id', db.Integer, db.ForeignKey('teacher.id'), primary_key=True),
    db.Column('subject_id', db.Integer, db.ForeignKey('subject.id'), primary_key=True)
)

teacher_college_courses_association = db.Table(
    'teacher_college_courses',
    db.Column('teacher_id', db.Integer, db.ForeignKey('teacher.id'), primary_key=True),
    db.Column('course_id', db.Integer, db.ForeignKey('course.id'), primary_key=True)
)

student_electives_association = db.Table(
    'student_electives',
    db.Column('student_id', db.Integer, db.ForeignKey('student.id'), primary_key=True),
    db.Column('subject_id', db.Integer, db.ForeignKey('subject.id'), primary_key=True)
)


# --- CORE DATABASE MODELS ---

class AppConfig(db.Model):
    key = db.Column(db.String(50), primary_key=True)
    value = db.Column(db.Text, nullable=False)


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=True)
    password = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False)  # admin, teacher, student

    # --- Cybersecurity Controls ---
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    failed_login_attempts = db.Column(db.Integer, default=0, nullable=False)
    locked_until = db.Column(db.DateTime, nullable=True)
    mfa_secret = db.Column(db.String(32), nullable=True)
    mfa_enabled = db.Column(db.Boolean, default=False, nullable=False)
    last_login_at = db.Column(db.DateTime, nullable=True)
    last_login_ip = db.Column(db.String(45), nullable=True)
    password_changed_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), nullable=True)

    student = relationship("Student", back_populates="user", uselist=False, cascade="all, delete-orphan")
    teacher = relationship("Teacher", back_populates="user", uselist=False, cascade="all, delete-orphan")

    def set_password(self, raw_password: str):
        """Hashes password using PBKDF2-HMAC-SHA256 with 600,000 iterations."""
        self.password = generate_password_hash(raw_password, method='pbkdf2:sha256:600000')
        self.password_changed_at = datetime.now(timezone.utc)

    def check_password(self, raw_password: str) -> bool:
        """Verifies password against stored cryptographic hash."""
        return check_password_hash(self.password, raw_password)

    def is_locked(self) -> bool:
        """Checks if account is temporarily locked due to brute-force attempts."""
        if not self.locked_until:
            return False
        locked = self.locked_until
        if locked.tzinfo is None:
            locked = locked.replace(tzinfo=timezone.utc)
        return datetime.now(timezone.utc) < locked

    def register_failed_login(self, max_attempts: int = 5, lockout_minutes: int = 15):
        """Increments failed login counter and locks account when threshold is reached."""
        self.failed_login_attempts = (self.failed_login_attempts or 0) + 1
        if self.failed_login_attempts >= max_attempts:
            self.locked_until = datetime.now(timezone.utc) + timedelta(minutes=lockout_minutes)

    def reset_failed_logins(self, ip_address: str = None):
        """Resets brute-force counters upon successful authentication."""
        self.failed_login_attempts = 0
        self.locked_until = None
        self.last_login_at = datetime.now(timezone.utc)
        if ip_address:
            self.last_login_ip = ip_address


# --- School Structure Models ---
class SchoolGroup(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)


class Grade(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(50), nullable=False)
    group_id = db.Column(db.Integer, db.ForeignKey('school_group.id'))
    group = relationship('SchoolGroup', backref=db.backref('grades', cascade="all, delete-orphan"))


class Stream(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    group_id = db.Column(db.Integer, db.ForeignKey('school_group.id'))
    group = relationship('SchoolGroup', backref=db.backref('streams', cascade="all, delete-orphan"))


class Subject(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    code = db.Column(db.String(20), unique=True, nullable=False)
    weekly_hours = db.Column(db.Integer)
    is_elective = db.Column(db.Boolean)
    stream_id = db.Column(db.Integer, db.ForeignKey('stream.id'))
    stream = relationship('Stream', backref='subjects')


# --- College Structure Models ---
class Semester(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)


class Department(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    semester_id = db.Column(db.Integer, db.ForeignKey('semester.id'))
    semester = relationship('Semester', backref=db.backref('departments', cascade="all, delete-orphan"))


class Course(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    code = db.Column(db.String(20), unique=True, nullable=False)
    credits = db.Column(db.Integer)
    course_type = db.Column(db.String(20))
    department_id = db.Column(db.Integer, db.ForeignKey('department.id'))
    department = relationship('Department', backref='courses')


# --- People & Places ---
class Student(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), unique=True, nullable=False)
    full_name = db.Column(db.String(120), nullable=False)
    section_id = db.Column(db.Integer, db.ForeignKey('student_section.id'))
    user = relationship("User", back_populates="student")
    electives = relationship("Subject", secondary=student_electives_association, backref="students")


class Teacher(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), unique=True, nullable=False)
    full_name = db.Column(db.String(120), nullable=False)
    max_weekly_hours = db.Column(db.Integer, nullable=False, default=20)
    user = relationship("User", back_populates="teacher")
    subjects = relationship("Subject", secondary=teacher_school_subjects_association, backref="teachers_school")
    courses = relationship("Course", secondary=teacher_college_courses_association, backref="teachers_college")


class StudentSection(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(50), nullable=False)
    capacity = db.Column(db.Integer, nullable=False)
    grade_id = db.Column(db.Integer, db.ForeignKey('grade.id'), nullable=True)
    department_id = db.Column(db.Integer, db.ForeignKey('department.id'), nullable=True)
    students = relationship("Student", backref="section")
    grade = relationship("Grade", backref="sections")
    department = relationship("Department", backref="sections")


class Classroom(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    room_id = db.Column(db.String(50), unique=True, nullable=False)
    capacity = db.Column(db.Integer, nullable=False)
    features = db.Column(json_type, nullable=False, default=lambda: [])
    latitude = db.Column(db.Float, nullable=True)
    longitude = db.Column(db.Float, nullable=True)
    geofence_radius = db.Column(db.Integer, nullable=False, default=50)  # meters


# --- Core Functional Models (With HMAC Integrity Support) ---
class TimetableEntry(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    day = db.Column(db.String(10), nullable=False)
    period = db.Column(db.Integer, nullable=False)
    teacher_id = db.Column(db.Integer, db.ForeignKey('teacher.id'), nullable=False)
    subject_id = db.Column(db.Integer, db.ForeignKey('subject.id'), nullable=True)
    course_id = db.Column(db.Integer, db.ForeignKey('course.id'), nullable=True)
    section_id = db.Column(db.Integer, db.ForeignKey('student_section.id'), nullable=False)
    classroom_id = db.Column(db.Integer, db.ForeignKey('classroom.id'), nullable=False)
    integrity_hmac = db.Column(db.String(64), nullable=True)  # Cryptographic tamper check

    # Relationships
    teacher = relationship("Teacher", backref="timetable_entries")
    subject = relationship("Subject", backref="timetable_entries")
    course = relationship("Course", backref="timetable_entries")
    section = relationship("StudentSection", backref="timetable_entries")
    classroom = relationship("Classroom", backref="timetable_entries")

    def compute_hmac(self, secret_key: str) -> str:
        payload = f"{self.day}|{self.period}|{self.teacher_id}|{self.subject_id}|{self.course_id}|{self.section_id}|{self.classroom_id}"
        return hmac.new(secret_key.encode('utf-8'), payload.encode('utf-8'), hashlib.sha256).hexdigest()

    def sign(self, secret_key: str):
        self.integrity_hmac = self.compute_hmac(secret_key)

    def verify_integrity(self, secret_key: str) -> bool:
        if not self.integrity_hmac:
            return False
        return hmac.compare_digest(self.integrity_hmac, self.compute_hmac(secret_key))


class AttendanceSession(db.Model):
    """Time-bound, geofenced attendance session generated by Admin or Teacher."""
    id = db.Column(db.Integer, primary_key=True)
    entry_id = db.Column(db.Integer, db.ForeignKey('timetable_entry.id'), nullable=False)
    created_by = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    otp_code = db.Column(db.String(10), nullable=False, index=True)
    latitude = db.Column(db.Float, nullable=False)
    longitude = db.Column(db.Float, nullable=False)
    radius_meters = db.Column(db.Integer, nullable=False, default=50)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    expires_at = db.Column(db.DateTime, nullable=False)
    is_active = db.Column(db.Boolean, default=True, nullable=False)

    entry = relationship("TimetableEntry", backref="attendance_sessions")
    creator = relationship("User", backref="created_attendance_sessions")

    def is_expired(self) -> bool:
        exp = self.expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        return datetime.now(timezone.utc) > exp


class AttendanceRecord(db.Model):
    """Cryptographically signed, geofence- & device-bound student attendance record."""
    id = db.Column(db.Integer, primary_key=True)
    session_id = db.Column(db.Integer, db.ForeignKey('attendance_session.id'), nullable=True)
    student_id = db.Column(db.Integer, db.ForeignKey('student.id'), nullable=False)
    entry_id = db.Column(db.Integer, db.ForeignKey('timetable_entry.id'), nullable=False)
    date = db.Column(db.Date, nullable=False)
    status = db.Column(db.String(10), nullable=False, default='Present')
    marked_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc).replace(microsecond=0), nullable=False)
    student_lat = db.Column(db.Float, nullable=True)
    student_lng = db.Column(db.Float, nullable=True)
    distance_meters = db.Column(db.Float, nullable=True)
    ip_address = db.Column(db.String(45), nullable=True)
    device_hash = db.Column(db.String(64), nullable=True, index=True)
    hw_fingerprint_hash = db.Column(db.String(64), nullable=True, index=True)
    integrity_hmac = db.Column(db.String(64), nullable=True)

    student = relationship("Student", backref="attendance_records")
    entry = relationship("TimetableEntry", backref="attendance_records")
    attendance_session = relationship("AttendanceSession", backref="records")

    def compute_hmac(self, secret_key: str) -> str:
        date_str = self.date.isoformat() if self.date else ""
        lat_str = f"{round(self.student_lat, 6)}" if self.student_lat is not None else ""
        lng_str = f"{round(self.student_lng, 6)}" if self.student_lng is not None else ""
        dist_str = f"{round(self.distance_meters, 2)}" if self.distance_meters is not None else ""
        payload = (
            f"{self.session_id}|{self.student_id}|{self.entry_id}|{date_str}|"
            f"{self.status}|{lat_str}|{lng_str}|{dist_str}|"
            f"{self.device_hash or ''}|{self.hw_fingerprint_hash or ''}"
        )
        return hmac.new(secret_key.encode('utf-8'), payload.encode('utf-8'), hashlib.sha256).hexdigest()

    def sign(self, secret_key: str):
        self.integrity_hmac = self.compute_hmac(secret_key)

    def verify_integrity(self, secret_key: str) -> bool:
        if not self.integrity_hmac:
            return False
        return hmac.compare_digest(self.integrity_hmac, self.compute_hmac(secret_key))

class Exam(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    date = db.Column(db.DateTime, nullable=False)
    duration = db.Column(db.Integer, nullable=False, default=180)  # Duration in minutes
    type = db.Column(db.String(20), nullable=False, default='final')  # final, midterm, quiz
    subject_id = db.Column(db.Integer, db.ForeignKey('subject.id'), nullable=True)
    course_id = db.Column(db.Integer, db.ForeignKey('course.id'), nullable=True)
    integrity_hmac = db.Column(db.String(64), nullable=True)  # Cryptographic tamper check

    # Relationships
    subject = relationship("Subject", backref="exams")
    course = relationship("Course", backref="exams")
    seating_plans = relationship("ExamSeating", backref="exam", cascade="all, delete-orphan")

    def compute_hmac(self, secret_key: str) -> str:
        date_str = self.date.replace(microsecond=0).isoformat() if self.date else ""
        payload = f"{self.name}|{date_str}|{self.duration}|{self.type}|{self.subject_id}|{self.course_id}"
        return hmac.new(secret_key.encode('utf-8'), payload.encode('utf-8'), hashlib.sha256).hexdigest()

    def sign(self, secret_key: str):
        self.integrity_hmac = self.compute_hmac(secret_key)

    def verify_integrity(self, secret_key: str) -> bool:
        if not self.integrity_hmac:
            return False
        return hmac.compare_digest(self.integrity_hmac, self.compute_hmac(secret_key))


class ExamSeating(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    exam_id = db.Column(db.Integer, db.ForeignKey('exam.id'), nullable=False)
    student_id = db.Column(db.Integer, db.ForeignKey('student.id'), nullable=False)
    classroom_id = db.Column(db.Integer, db.ForeignKey('classroom.id'), nullable=False)
    seat_number = db.Column(db.String(10))

    # Relationships
    student = relationship("Student", backref="exam_seatings")
    classroom = relationship("Classroom", backref="exam_seatings")


# --- System & Tamper-Evident Security Logging ---
class ActivityLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    level = db.Column(db.String(20))
    message = db.Column(db.String(255))

    @property
    def time_ago(self):
        timestamp_to_compare = self.timestamp
        if timestamp_to_compare.tzinfo is None:
            timestamp_to_compare = timestamp_to_compare.replace(tzinfo=timezone.utc)

        delta = datetime.now(timezone.utc) - timestamp_to_compare
        if delta < timedelta(minutes=1):
            return "just now"
        elif delta < timedelta(hours=1):
            return f"{delta.seconds // 60} minutes ago"
        elif delta < timedelta(days=1):
            return f"{delta.seconds // 3600} hours ago"
        else:
            return f"{delta.days} days ago"


class SecurityAuditLog(db.Model):
    """Tamper-evident SHA-256 hash-chained security audit trail."""
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc).replace(microsecond=0), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    username = db.Column(db.String(80), nullable=True)
    ip_address = db.Column(db.String(45), nullable=True)
    action = db.Column(db.String(100), nullable=False)       # e.g., LOGIN_FAILED, ROLE_VIOLATION, EXAM_SIGNED
    severity = db.Column(db.String(20), default='INFO', nullable=False)  # INFO, WARNING, CRITICAL
    details = db.Column(db.Text, nullable=True)
    prev_hash = db.Column(db.String(64), nullable=False)
    entry_hash = db.Column(db.String(64), nullable=False)

    @staticmethod
    def compute_hash(timestamp_iso: str, user_id, action: str, severity: str, details: str, prev_hash: str) -> str:
        payload = f"{timestamp_iso}|{user_id}|{action}|{severity}|{details}|{prev_hash}"
        return hashlib.sha256(payload.encode('utf-8')).hexdigest()

    @classmethod
    def log_event(cls, action: str, details: str = "", user=None, ip_address: str = None, severity: str = "INFO"):
        """Appends a cryptographically chained entry to the security log."""
        last_entry = cls.query.order_by(cls.id.desc()).first()
        prev_hash = last_entry.entry_hash if last_entry else "GENESIS"
        now = datetime.now(timezone.utc).replace(microsecond=0)
        user_id = user.id if user else None
        username = user.username if user else "anonymous"

        entry_hash = cls.compute_hash(now.isoformat(), user_id, action, severity, details or "", prev_hash)
        log = cls(
            timestamp=now,
            user_id=user_id,
            username=username,
            ip_address=ip_address,
            action=action,
            severity=severity,
            details=details or "",
            prev_hash=prev_hash,
            entry_hash=entry_hash
        )
        db.session.add(log)
        db.session.commit()
        return log

    @classmethod
    def verify_chain(cls):
        """
        Walks the entire audit log chain to detect manual database edits or deletions.
        Returns: (is_valid: bool, tampered_id: int | None)
        """
        logs = cls.query.order_by(cls.id.asc()).all()
        expected_prev = "GENESIS"
        for log in logs:
            if log.prev_hash != expected_prev:
                return False, log.id
            ts = log.timestamp.replace(tzinfo=timezone.utc) if log.timestamp.tzinfo is None else log.timestamp
            recomputed = cls.compute_hash(
                ts.replace(microsecond=0).isoformat(),
                log.user_id,
                log.action,
                log.severity,
                log.details or "",
                log.prev_hash
            )
            if not hmac.compare_digest(recomputed, log.entry_hash):
                return False, log.id
            expected_prev = log.entry_hash
        return True, None


class SystemMetric(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    date = db.Column(db.Date, default=lambda: datetime.now(timezone.utc).date())
    key = db.Column(db.String(50))
    value = db.Column(db.Integer)