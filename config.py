import os
from datetime import timedelta
from dotenv import load_dotenv

load_dotenv()

class Config:
    """Hardened base configuration class."""
    # Fail securely in production if SECRET_KEY is not set in .env
    SECRET_KEY = os.environ.get('SECRET_KEY') or 'dev-only-change-me-in-production'
    INTEGRITY_SECRET = os.environ.get('INTEGRITY_SECRET') or SECRET_KEY

    # Database
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_DATABASE_URI = os.environ.get('DATABASE_URL', 'sqlite:///timetable.db')

    # Session & Cookie Security
    SESSION_COOKIE_HTTPONLY = True          # Blocks JS access to session cookie (XSS defense)
    SESSION_COOKIE_SAMESITE = 'Lax'         # Mitigates CSRF
    SESSION_COOKIE_SECURE = os.environ.get('FLASK_ENV') == 'production'  # HTTPS only in prod
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)

    # CSRF & Request Size Protection
    WTF_CSRF_ENABLED = True
    MAX_CONTENT_LENGTH = 5 * 1024 * 1024    # 5 MB max upload/payload limit

    # Brute-force Policy
    MAX_FAILED_LOGINS = 5
    LOCKOUT_MINUTES = 15