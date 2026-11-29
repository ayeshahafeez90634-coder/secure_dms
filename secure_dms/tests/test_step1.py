import sqlite3
from app.db import get_db
from app.audit import verify_chain
from app.auth import create_user

PW = "Correct-Horse-42!"


def reg(c, u="alice", p=PW):
    return c.post("/api/auth/register", json={"username": u, "password": p})


def login(c, u="alice", p=PW):
    return c.post("/api/auth/login", json={"username": u, "password": p})


def test_register_and_weak_password(client):
    assert reg(client).status_code == 201
    assert reg(client).status_code == 409                       # duplicate
    assert reg(client, "bob", "short").status_code == 400       # weak
    assert reg(client, "bad name!", PW).status_code == 400      # bad username


def test_login_me_logout(client):
    reg(client)
    assert client.get("/api/auth/me").status_code == 401        # not logged in
    assert login(client).status_code == 200
    assert client.get("/api/auth/me").get_json()["username"] == "alice"
    assert client.post("/api/auth/logout").status_code == 200
    assert client.get("/api/auth/me").status_code == 401


def test_wrong_password_generic_and_lockout(client):
    reg(client)
    r1 = login(client, p="wrong-password-1")
    r2 = login(client, "ghost", "wrong-password-1")              # unknown user -> same message
    assert r1.get_json() == r2.get_json()
    for _ in range(3):
        login(client, p="wrong-password-1")
    assert login(client).status_code == 401                      # locked even with correct password


def test_private_key_not_stored_in_clear(app, client):
    reg(client)
    with app.app_context():
        u = get_db().execute("SELECT * FROM users").fetchone()
        from cryptography.hazmat.primitives import serialization
        try:
            serialization.load_der_private_key(u["enc_private_key"], password=None)
            assert False, "private key stored unencrypted!"
        except Exception:
            pass
        assert PW.encode() not in b"".join(bytes(u[k]) if isinstance(u[k], (bytes, bytearray)) else str(u[k]).encode() for k in u.keys())


def test_public_signup_cannot_set_admin(app, client):
    client.post("/api/auth/register", json={"username": "mallory", "password": PW, "role": "admin"})
    with app.app_context():
        assert get_db().execute("SELECT role FROM users").fetchone()["role"] == "user"


def test_audit_chain_and_tamper_detection(app, client):
    reg(client); login(client); client.post("/api/auth/logout")
    with app.app_context():
        db = get_db()
        assert verify_chain(db) == (True, None)
        # 1) normal UPDATE/DELETE blocked by triggers
        for sql in ("UPDATE audit_log SET outcome='success' WHERE id=2", "DELETE FROM audit_log WHERE id=2"):
            try:
                db.execute(sql); assert False
            except sqlite3.DatabaseError:
                pass
        # 2) attacker with raw file access drops trigger and edits -> chain detects it
        db.execute("DROP TRIGGER audit_no_update")
        db.execute("UPDATE audit_log SET action='nothing_to_see' WHERE id=2"); db.commit()
        ok, bad = verify_chain(db)
        assert not ok and bad == 2


def test_audit_never_logs_secrets(app, client):
    reg(client); login(client)
    with app.app_context():
        rows = get_db().execute("SELECT * FROM audit_log").fetchall()
        blob = " ".join(str(tuple(r)) for r in rows)
        assert PW not in blob


def test_change_password_keeps_key(app, client):
    reg(client); login(client)
    new = "Another-Strong-Pass-9"
    assert client.post("/api/auth/change-password", json={"old_password": PW, "new_password": new}).status_code == 200
    assert client.get("/api/auth/me").status_code == 401
    assert login(client, p=PW).status_code == 401
    assert login(client, p=new).status_code == 200


def test_admin_role_enforced(app, client):
    from app.auth import role_required
    @app.get("/api/admin/ping")
    @role_required("admin")
    def ping(): return {"ok": True}
    reg(client); login(client)
    assert client.get("/api/admin/ping").status_code == 403
    with app.app_context():
        create_user(get_db(), "root", PW, role="admin")
    c2 = app.test_client(); login(c2, "root")
    assert c2.get("/api/admin/ping").status_code == 200
