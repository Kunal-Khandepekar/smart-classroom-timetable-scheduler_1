import os
from datetime import datetime, timezone
from flask import Flask, request, redirect, url_for, g, session, jsonify, flash
from flask_wtf.csrf import CSRFError

from config import Config
from extensions import db, csrf, limiter
from models import AppConfig, User, Subject, Course, TimetableEntry, SystemMetric


def create_app(config_class=Config):
    app = Flask(__name__)
    app.config.from_object(config_class)
    app.config.setdefault('FAKE_DATA_RUNNING', False)

    # --- Initialize Extensions ---
    db.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)

    with app.app_context():
        db.create_all()

    # --- Register Blueprints ---
    from routes.main import main_bp
    from routes.structure import structure_bp
    from routes.subjects import subjects_bp
    from routes.staff import staff_bp
    from routes.classrooms import classrooms_bp
    from routes.sections import sections_bp
    from routes.timetable import timetable_bp
    from routes.analytics import analytics_bp
    from routes.api import api_bp
    from routes.exams import exams_bp
    from routes.electives import electives_bp
    from routes.attendance import attendance_bp

    for bp in [
        main_bp, structure_bp, subjects_bp, staff_bp, classrooms_bp,
        sections_bp, timetable_bp, analytics_bp, api_bp, exams_bp,
        electives_bp, attendance_bp
    ]:
        app.register_blueprint(bp)

    # --- Security Headers Hook ---
    @app.after_request
    def apply_security_headers(response):
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
        # Allow geolocation on same-origin for Geofenced Smart Attendance
        response.headers['Permissions-Policy'] = 'geolocation=(self), microphone=(), camera=()'
        if session.get('user_id'):
            response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
        return response

    # --- Application Hooks ---
    @app.before_request
    def check_setup_and_session():
        session.permanent = True  # Enforces PERMANENT_SESSION_LIFETIME

        if app.config.get('FAKE_DATA_RUNNING'):
            return

        if request.endpoint and (
            'static' in request.endpoint or
            'main.setup' in request.endpoint or
            'main.generate_fake_data' in request.endpoint
        ):
            return

        try:
            if not AppConfig.query.filter_by(key='setup_complete', value='true').first():
                return redirect(url_for('main.setup'))

            config = AppConfig.query.filter_by(key='app_mode').first()
            if config:
                g.app_mode = config.value
        except Exception as e:
            app.logger.error(f"DB not ready yet: {e}")
            return None

    # --- Security & Error Handlers (No Stack Trace Leakage) ---
    @app.errorhandler(CSRFError)
    def handle_csrf_error(e):
        if request.is_json or request.path.startswith('/api/'):
            return jsonify({'success': False, 'error': 'CSRF token missing or expired. Refresh and retry.'}), 400
        flash('Security token expired or invalid. Please try again.', 'error')
        return redirect(request.referrer or url_for('main.login'))

    @app.errorhandler(429)
    def ratelimit_handler(e):
        if request.is_json or request.path.startswith('/api/'):
            return jsonify({'success': False, 'error': 'Too many requests. Please slow down.'}), 429
        flash('Too many attempts detected. Please wait a minute and try again.', 'error')
        return redirect(request.referrer or url_for('main.login'))

    @app.errorhandler(403)
    def forbidden(e):
        return jsonify({'success': False, 'error': 'Forbidden: insufficient permissions'}), 403

    @app.errorhandler(404)
    def not_found(e):
        return jsonify({'success': False, 'error': 'Resource not found'}), 404

    @app.errorhandler(500)
    def internal_error(e):
        db.session.rollback()
        return jsonify({'success': False, 'error': 'Internal server error'}), 500

    # --- Global Variables ---
    @app.context_processor
    def inject_global_vars():
        try:
            config = AppConfig.query.filter_by(key='institute_name').first()
            return {'institute_name': config.value if config else 'Scheduler'}
        except Exception:
            return {'institute_name': 'Scheduler'}

    # --- Metrics Safe Execution ---
    with app.app_context():
        try:
            today = datetime.now(timezone.utc).date()
            if not SystemMetric.query.filter_by(date=today).first():
                db.session.add_all([
                    SystemMetric(key='total_students', value=User.query.filter_by(role='student').count()),
                    SystemMetric(key='total_teachers', value=User.query.filter_by(role='teacher').count()),
                    SystemMetric(key='total_subjects', value=Subject.query.count() + Course.query.count()),
                    SystemMetric(key='classes_scheduled', value=TimetableEntry.query.count()),
                ])
                db.session.commit()
        except Exception as e:
            app.logger.error(f"Metrics error: {e}")

    return app


if __name__ == '__main__':
    app = create_app()
    debug_mode = os.environ.get('FLASK_DEBUG', 'False').lower() == 'true'
    app.run(debug=debug_mode, host='127.0.0.1', port=8000)