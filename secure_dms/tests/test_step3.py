import io, time, glob, os
from app.db import get_db
from app.audit import verify_chain
from app.auth import create_user
from app.sessions import STORE
from app import crypto
from tests.test_step1 import reg, login, PW
from tests.test_step2 import up, SECRET


def users(app, *names):
    out = []
    for n in names:
        c = app.test_client(); reg(c, n); login(c, n); out.append(c)
    return out


def share(c, did, user, perm="viewer", **kw):
    return c.post(f"/api/documents/{did}/share", json={"username": user, "permission": perm, **kw})


def admin_client(app):
    with app.app_context():
        create_user(get_db(), "root", PW, role="admin")
    c = app.test_client(); login(c, "root"); return c


def test_viewer_can_read_but_not_modify(app):
    a, b = users(app, "alice", "bob")
    did = up(a).get_json()["id"]
    assert b.get(f"/api/documents/{did}").status_code == 404           # before sharing
    assert share(a, did, "bob").status_code == 200
    assert b.get(f"/api/documents/{did}").data == SECRET
    assert b.get("/api/documents").get_json()[0]["name"] == "salaries.txt"
    assert b.get("/api/documents").get_json()[0]["permission"] == "viewer"
    # privilege misuse -> 403
    assert b.delete(f"/api/documents/{did}").status_code == 403
    assert b.put(f"/api/documents/{did}", data={"file": (io.BytesIO(b"x"), "x")}, content_type="multipart/form-data").status_code == 403
    assert share(b, did, "alice").status_code == 403
    assert b.get(f"/api/documents/{did}/shares").status_code == 403
    assert a.get(f"/api/documents/{did}").data == SECRET                # untouched
    with app.app_context():
        assert get_db().execute("SELECT COUNT(*) c FROM audit_log WHERE action='privilege_denied'").fetchone()["c"] == 4


def test_editor_can_update_not_delete(app):
    a, b = users(app, "alice", "bob")
    did = up(a).get_json()["id"]; share(a, did, "bob", "editor")
    r = b.put(f"/api/documents/{did}", data={"file": (io.BytesIO(b"edited by bob"), "n")}, content_type="multipart/form-data")
    assert r.status_code == 200
    assert a.get(f"/api/documents/{did}").data == b"edited by bob"
    assert a.get(f"/api/documents/{did}/verify").status_code == 200
    assert b.delete(f"/api/documents/{did}").status_code == 403


def test_revocation_rotates_key_and_blocks_access(app):
    a, b, c = users(app, "alice", "bob", "carol")
    did = up(a).get_json()["id"]; share(a, did, "bob"); share(a, did, "carol")
    path = os.path.join(app.config["STORAGE_DIR"], did + ".enc")
    old_blob = open(path, "rb").read()
    with app.app_context():
        bob_id = get_db().execute("SELECT id FROM users WHERE username='bob'").fetchone()["id"]
        old_wrapped = get_db().execute("SELECT wrapped_dek FROM document_access WHERE user_id=?", (bob_id,)).fetchone()["wrapped_dek"]
    bob_key = next(s["key"] for s in STORE._s.values() if s["user_id"] == bob_id)
    old_dek = crypto.unwrap_key(bob_key, old_wrapped)
    assert b.get(f"/api/documents/{did}").status_code == 200
    r = a.delete(f"/api/documents/{did}/share/bob"); assert r.get_json()["key_rotated"] is True
    # bob is out
    assert b.get(f"/api/documents/{did}").status_code == 404
    assert b.get("/api/documents").get_json() == []
    # the blob changed, and bob's OLD key can no longer decrypt the stored blob
    new_blob = open(path, "rb").read(); assert new_blob != old_blob
    try:
        crypto.aead_decrypt(old_dek, new_blob, did.encode()); assert False
    except crypto.CryptoError:
        pass
    # alice and carol unaffected, filename still decrypts
    assert a.get(f"/api/documents/{did}").data == SECRET
    assert c.get(f"/api/documents/{did}").data == SECRET
    assert c.get("/api/documents").get_json()[0]["name"] == "salaries.txt"
    assert a.get(f"/api/documents/{did}/verify").status_code == 200
    assert a.delete(f"/api/documents/{did}/share/bob").status_code == 404   # already revoked


def test_expiry_enforced_server_side(app):
    a, b = users(app, "alice", "bob")
    did = up(a).get_json()["id"]
    assert share(a, did, "bob", expires_in_seconds=3600).status_code == 200
    assert b.get(f"/api/documents/{did}").status_code == 200
    with app.app_context():
        db = get_db(); db.execute("UPDATE document_access SET expires_at=? WHERE user_id=2", (time.time() - 1,)); db.commit()
    assert b.get(f"/api/documents/{did}").status_code == 404
    assert b.get("/api/documents").get_json() == []


def test_share_validation(app):
    a, b = users(app, "alice", "bob")
    did = up(a).get_json()["id"]
    assert share(a, did, "bob", "owner").status_code == 400
    assert share(a, did, "bob", "admin").status_code == 400
    assert share(a, did, "ghost").status_code == 404
    assert share(a, did, "alice").status_code == 400
    assert share(a, did, "bob", expires_in_seconds=5).status_code == 400
    assert share(a, did, "bob", expires_in_seconds="soon").status_code == 400
    assert share(b, did, "alice").status_code == 404                   # non-grantee cannot even see the doc
    assert share(a, did, "bob", "editor").status_code == 200
    assert a.get(f"/api/documents/{did}/shares").get_json()[0]["permission"] == "editor"


def test_admin_has_no_content_access(app):
    a, = users(app, "alice")
    did = up(a).get_json()["id"]
    adm = admin_client(app)
    assert adm.get(f"/api/documents/{did}").status_code == 404          # cannot read
    assert adm.delete(f"/api/documents/{did}").status_code == 404       # cannot use owner path
    assert share(adm, did, "alice").status_code == 404
    docs = adm.get("/api/admin/documents").get_json()
    assert docs[0]["owner"] == "alice" and "name" not in docs[0] and "salaries" not in str(docs)
    assert a.get("/api/admin/users").status_code == 403                 # normal user blocked
    assert a.get("/api/admin/audit").status_code == 403
    assert app.test_client().get("/api/admin/users").status_code == 401
    assert len(adm.get("/api/admin/users").get_json()) == 2


def test_admin_audit_and_takedown(app):
    a, b = users(app, "alice", "bob")
    did = up(a).get_json()["id"]; b.get(f"/api/documents/{did}")        # bob's denied attempt
    adm = admin_client(app)
    j = adm.get("/api/admin/audit?action=access_denied").get_json()
    assert j["chain_ok"] and len(j["entries"]) == 1 and j["entries"][0]["outcome"] == "denied"
    assert adm.get("/api/admin/audit/verify").get_json()["chain_ok"]
    assert adm.delete(f"/api/admin/documents/{did}").status_code == 200
    assert glob.glob(os.path.join(app.config["STORAGE_DIR"], "*.enc")) == []
    with app.app_context():
        acts = [r["action"] for r in get_db().execute("SELECT action FROM audit_log")]
        assert "admin_view_audit" in acts and "admin_delete_document" in acts


def test_audit_tamper_visible_to_admin(app):
    a, = users(app, "alice"); up(a)
    adm = admin_client(app)
    with app.app_context():
        db = get_db(); db.execute("DROP TRIGGER audit_no_update")
        db.execute("UPDATE audit_log SET actor_id=999 WHERE id=3"); db.commit()
    j = adm.get("/api/admin/audit/verify").get_json()
    assert j["chain_ok"] is False and j["first_bad_id"] == 3


def test_share_and_revoke_are_audited(app):
    a, b = users(app, "alice", "bob")
    did = up(a).get_json()["id"]; share(a, did, "bob"); a.delete(f"/api/documents/{did}/share/bob")
    with app.app_context():
        db = get_db()
        acts = [r["action"] for r in db.execute("SELECT action FROM audit_log")]
        assert "share" in acts and "revoke" in acts
        assert verify_chain(db) == (True, None)
