import sqlite3
from app.db import get_db
from app.audit import get_anchor, check_anchor, verify_chain
from tests.test_step1 import reg, login


def test_anchor_detects_tail_truncation(app, client):
    reg(client); login(client); client.post("/api/auth/logout")
    with app.app_context():
        db = get_db()
        anchor = get_anchor(db)
        assert check_anchor(db, anchor)
        db.execute("DROP TRIGGER audit_no_delete")
        last = db.execute("SELECT MAX(id) m FROM audit_log").fetchone()["m"]
        db.execute("DELETE FROM audit_log WHERE id >= ?", (last - 1,)); db.commit()
        assert verify_chain(db) == (True, None)       # chain alone cannot see tail removal
        assert not check_anchor(db, anchor)           # the off-server anchor does
        assert not check_anchor(db, "garbage")


def test_full_attack_demo_passes():
    import security_demo
    assert security_demo.run(write=False) is True
