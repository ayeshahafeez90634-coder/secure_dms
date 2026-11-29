import os, glob
from app.db import get_db
from app.audit import verify_chain
from tests.test_step1 import reg, login, PW
from tests.test_step2 import up
from tests.test_step3 import users, admin_client


def test_suspicious_activity_rules(app):
    a, b = users(app, "alice", "bob")
    did = up(a).get_json()["id"]
    for _ in range(6):
        b.get(f"/api/documents/{did}")                                   # bob probes alice's document
    for _ in range(5):
        app.test_client().post("/api/auth/login", json={"username": "alice", "password": "wrong-password-9"})
    p = glob.glob(os.path.join(app.config["STORAGE_DIR"], "*.enc"))[0]
    raw = bytearray(open(p, "rb").read()); raw[20] ^= 1; open(p, "wb").write(bytes(raw))
    a.get(f"/api/documents/{did}")                                       # integrity failure
    adm = admin_client(app)
    j = adm.get("/api/admin/suspicious").get_json()
    found = {(f["rule"], f["subject"]): f for f in j["findings"]}
    assert ("repeated_denied_access", "bob") in found and found[("repeated_denied_access", "bob")]["count"] == 6
    assert ("failed_logins", "alice") in found
    integ = [f for f in j["findings"] if f["rule"] == "integrity_failure"]
    assert integ and integ[0]["severity"] == "high" and j["findings"][0]["severity"] == "high"
    assert not any(f["subject"] == "alice" and f["rule"] == "repeated_denied_access" for f in j["findings"])
    with app.app_context():
        assert verify_chain(get_db()) == (True, None)
        assert get_db().execute("SELECT COUNT(*) c FROM audit_log WHERE action='admin_view_suspicious'").fetchone()["c"] == 1


def test_suspicious_is_admin_only_and_quiet_when_clean(app):
    a, = users(app, "alice")
    assert a.get("/api/admin/suspicious").status_code == 403
    assert app.test_client().get("/api/admin/suspicious").status_code == 401
    adm = admin_client(app)
    assert adm.get("/api/admin/suspicious?hours=abc").get_json()["window_hours"] == 24
    assert adm.get("/api/admin/suspicious").get_json()["findings"] == []


def test_seed_demo_creates_accounts_and_documents(app):
    import seed_demo
    people = seed_demo.seed(app, say=lambda *_: None)
    assert set(people) == {"alice", "bob", "carol"}
    assert len(people["alice"].get("/api/documents").get_json()) == 3
    assert [d["name"] for d in people["bob"].get("/api/documents").get_json()] == ["sample_confidential_memo.txt"]
    assert people["carol"].get("/api/documents").get_json()[0]["permission"] == "editor"
    seed_demo.seed(app, say=lambda *_: None)                              # idempotent
    assert len(people["alice"].get("/api/documents").get_json()) == 3
    with app.app_context():
        assert get_db().execute("SELECT role FROM users WHERE username='demoadmin'").fetchone()["role"] == "admin"
