import re, os, time, secrets
from datetime import datetime, timezone
from functools import wraps
from flask import Blueprint, request, jsonify, session, g, current_app
from .db import get_db
from . import crypto
from .audit import log_event
from .sessions import STORE

bp = Blueprint("auth", __name__, url_prefix="/api/auth")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")


def _err(msg, code):
    return jsonify(error=msg), code


def create_user(db, username, password, role="user"):
    """Shared by /register and the admin CLI. Generates the user's key pair."""
    salt = os.urandom(16)
    kek = crypto.derive_kek(password, salt)
    pub, enc_priv = crypto.generate_keypair(kek, aad=username.lower().encode())
    cur = db.execute(
        "INSERT INTO users (username, role, pw_hash, kdf_salt, public_key, enc_private_key, created_at)"
        " VALUES (?,?,?,?,?,?,?)",
        (username, role, crypto.hash_password(password), salt, pub, enc_priv,
         datetime.now(timezone.utc).isoformat(timespec="seconds")))
    db.commit()
    return cur.lastrowid


def validate_credentials(username, password):
    if not isinstance(username, str) or not USERNAME_RE.match(username):
        return "Username must be 3-32 chars: letters, digits, _ . -"
    min_len = current_app.config["MIN_PASSWORD_LEN"]
    if not isinstance(password, str) or len(password) < min_len:
        return f"Password must be at least {min_len} characters"
    if password.lower() == username.lower() or len(set(password)) < 5:
        return "Password is too weak"
    return None


@bp.get("/csrf")
def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return jsonify(csrf=session["csrf"])


@bp.post("/register")
def register():
    data = request.get_json(silent=True) or {}
    username, password = data.get("username"), data.get("password")
    problem = validate_credentials(username, password)
    if problem:
        return _err(problem, 400)
    db = get_db()
    if db.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
        log_event(db, None, "register", username, "failure", {"reason": "duplicate"})
        return _err("Username unavailable", 409)
    uid = create_user(db, username, password, role="user")   # public signup can never create admins
    log_event(db, uid, "register", username)
    return jsonify(id=uid, username=username), 201


@bp.post("/login")
def login():
    data = request.get_json(silent=True) or {}
    username, password = data.get("username"), data.get("password")
    if not isinstance(username, str) or not isinstance(password, str):
        return _err("Invalid credentials", 401)
    db, cfg = get_db(), current_app.config
    user = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()

    if user and user["locked_until"] > time.time():
        log_event(db, user["id"], "login", username, "failure", {"reason": "locked"})
        return _err("Invalid credentials or account temporarily locked", 401)

    ok = crypto.verify_password(user["pw_hash"] if user else None, password)
    if not ok:
        if user:
            fails = user["failed_logins"] + 1
            locked = time.time() + cfg["LOCKOUT_SECONDS"] if fails >= cfg["MAX_FAILED_LOGINS"] else 0
            db.execute("UPDATE users SET failed_logins=?, locked_until=? WHERE id=?",
                       (0 if locked else fails, locked, user["id"]))
            db.commit()
        log_event(db, user["id"] if user else None, "login", username, "failure",
                  {"reason": "bad_credentials"})
        return _err("Invalid credentials or account temporarily locked", 401)

    db.execute("UPDATE users SET failed_logins=0, locked_until=0 WHERE id=?", (user["id"],))
    db.commit()
    kek = crypto.derive_kek(password, user["kdf_salt"])
    try:
        priv = crypto.unlock_private_key(kek, user["enc_private_key"], user["username"].lower().encode())
    except crypto.CryptoError:
        log_event(db, user["id"], "login", username, "failure", {"reason": "key_unlock_failed"})
        return _err("Invalid credentials", 401)

    session.clear()                                           # prevents session fixation
    session["sid"] = STORE.create(user["id"], user["role"], priv)
    session["csrf"] = secrets.token_urlsafe(32)               # fresh CSRF token per login
    log_event(db, user["id"], "login", username)
    return jsonify(id=user["id"], username=user["username"], role=user["role"], csrf=session["csrf"])


def login_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        s = STORE.get(session.get("sid"), current_app.config["SESSION_IDLE_SECONDS"])
        if not s:
            return _err("Authentication required", 401)
        g.user_id, g.role, g.private_key = s["user_id"], s["role"], s["key"]
        return fn(*a, **kw)
    return wrapper


def role_required(*roles):
    """Server-side role check (never rely on hidden UI buttons)."""
    def deco(fn):
        @wraps(fn)
        @login_required
        def wrapper(*a, **kw):
            if g.role not in roles:
                log_event(get_db(), g.user_id, "privilege_denied", request.path, "denied")
                return _err("Forbidden", 403)
            return fn(*a, **kw)
        return wrapper
    return deco


@bp.post("/logout")
@login_required
def logout():
    STORE.destroy(session.get("sid"))
    log_event(get_db(), g.user_id, "logout")
    session.clear()
    return jsonify(ok=True)


@bp.get("/me")
@login_required
def me():
    u = get_db().execute("SELECT id, username, role, created_at FROM users WHERE id=?", (g.user_id,)).fetchone()
    return jsonify(dict(u))


@bp.post("/change-password")
@login_required
def change_password():
    """Re-wraps the SAME private key under a new KEK, so existing document access keeps working."""
    data = request.get_json(silent=True) or {}
    old, new = data.get("old_password"), data.get("new_password")
    db = get_db()
    u = db.execute("SELECT * FROM users WHERE id=?", (g.user_id,)).fetchone()
    if not crypto.verify_password(u["pw_hash"], old or ""):
        log_event(db, g.user_id, "change_password", None, "failure", {"reason": "bad_old_password"})
        return _err("Invalid credentials", 401)
    problem = validate_credentials(u["username"], new)
    if problem:
        return _err(problem, 400)
    from cryptography.hazmat.primitives import serialization
    priv_der = g.private_key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption())
    salt = os.urandom(16)
    enc = crypto.aead_encrypt(crypto.derive_kek(new, salt), priv_der, u["username"].lower().encode())
    db.execute("UPDATE users SET pw_hash=?, kdf_salt=?, enc_private_key=? WHERE id=?",
               (crypto.hash_password(new), salt, enc, g.user_id))
    db.commit()
    log_event(db, g.user_id, "change_password")
    STORE.destroy_user(g.user_id)                              # force re-login everywhere
    session.clear()
    return jsonify(ok=True, note="Please log in again")
