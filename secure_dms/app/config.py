"""Configuration and secret-key bootstrap.

Server-side secrets (Flask cookie key, audit HMAC key) are generated once and
stored in instance/ with 0600 permissions. They can be overridden by env vars.
They are NEVER stored in the database that an attacker may obtain.
"""
import os, secrets

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")


def _load_or_create_secret(name: str, env: str) -> bytes:
    if os.environ.get(env):
        return os.environ[env].encode()
    os.makedirs(INSTANCE_DIR, exist_ok=True)
    path = os.path.join(INSTANCE_DIR, name)
    if not os.path.exists(path):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(secrets.token_bytes(32))
    with open(path, "rb") as f:
        return f.read()


class Config:
    DATABASE = os.path.join(INSTANCE_DIR, "dms.sqlite3")
    STORAGE_DIR = os.path.join(INSTANCE_DIR, "blobs")      # encrypted files only (Step 2)
    MAX_CONTENT_LENGTH = 10 * 1024 * 1024                   # 10 MB upload cap
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("DMS_SECURE_COOKIES", "0") == "1"  # set 1 behind HTTPS
    SESSION_IDLE_SECONDS = 15 * 60
    MAX_FAILED_LOGINS = 5
    LOCKOUT_SECONDS = 5 * 60
    MIN_PASSWORD_LEN = 12
    SUSPICIOUS_DENIED_THRESHOLD = 5   # denied attempts per user in the window
    SUSPICIOUS_LOGIN_THRESHOLD = 5    # failed logins per target account / IP in the window
    CSRF_ENABLED = True
    RATELIMIT_ENABLED = True
    RATE_AUTH_LIMIT = 10        # login/register attempts per window per IP
    RATE_API_LIMIT = 120        # other API calls per window per IP
    RATE_WINDOW = 60

    @classmethod
    def load_secrets(cls):
        cls.SECRET_KEY = _load_or_create_secret("flask_secret.key", "DMS_SECRET_KEY")
        cls.AUDIT_KEY = _load_or_create_secret("audit_hmac.key", "DMS_AUDIT_KEY")
