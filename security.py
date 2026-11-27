import re
from functools import wraps
from flask import session, redirect, url_for, flash, request, jsonify
from models import User, SecurityAuditLog


def get_client_ip() -> str:
    """Safely extracts the client IP address."""
    forwarded = request.headers.get('X-Forwarded-For', '')
    if forwarded:
        return forwarded.split(',')[0].strip()
    return request.remote_addr or 'unknown'


def validate_password_policy(password: str) -> tuple[bool, str]:
    """Enforces NIST/OWASP-aligned password complexity."""
    if not password or len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if not re.search(r'[A-Z]', password):
        return False, "Password must contain at least one uppercase letter."
    if not re.search(r'[a-z]', password):
        return False, "Password must contain at least one lowercase letter."
    if not re.search(r'\d', password):
        return False, "Password must contain at least one digit."
    if not re.search(r'[!@#$%^&*(),.?\":{}|<>_\-+=\[\]\\;/`~]', password):
        return False, "Password must contain at least one special character."
    return True, ""


def login_required(f):
    """Ensures a valid, active user session exists."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        user_id = session.get('user_id')
        if not user_id:
            if request.is_json or request.path.startswith('/api/'):
                return jsonify({'success': False, 'error': 'Authentication required'}), 401
            flash('Please log in to continue.', 'error')
            return redirect(url_for('main.login'))

        user = User.query.get(user_id)
        if not user or not user.is_active:
            session.clear()
            if request.is_json or request.path.startswith('/api/'):
                return jsonify({'success': False, 'error': 'Account inactive or invalid'}), 401
            flash('Your session is invalid or your account has been disabled.', 'error')
            return redirect(url_for('main.login'))

        return f(*args, **kwargs)
    return decorated_function


def role_required(*allowed_roles):
    """Enforces Role-Based Access Control (RBAC) and logs privilege violations."""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            user_id = session.get('user_id')
            if not user_id:
                if request.is_json or request.path.startswith('/api/'):
                    return jsonify({'success': False, 'error': 'Authentication required'}), 401
                flash('Please log in to access this page.', 'error')
                return redirect(url_for('main.login'))

            user = User.query.get(user_id)
            if not user or not user.is_active:
                session.clear()
                return redirect(url_for('main.login'))

            if user.role not in allowed_roles:
                SecurityAuditLog.log_event(
                    action='RBAC_ACCESS_DENIED',
                    details=f"Role '{user.role}' attempted to access {request.method} {request.path} (requires {allowed_roles})",
                    user=user,
                    ip_address=get_client_ip(),
                    severity='WARNING'
                )
                if request.is_json or request.path.startswith('/api/'):
                    return jsonify({'success': False, 'error': 'Forbidden: insufficient privileges'}), 403
                flash('Access denied: you do not have permission to view that resource.', 'error')
                return redirect(url_for('main.dashboard'))

            return f(*args, **kwargs)
        return decorated_function
    return decorator