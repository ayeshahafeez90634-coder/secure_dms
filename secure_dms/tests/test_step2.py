import io, os, glob, sqlite3
from app.db import get_db
from app.audit import verify_chain
from tests.test_step1 import reg, login, PW

SECRET = b"TOP SECRET: salary list 2026 - Ahmed 500k"


def up(c, data=SECRET, name="salaries.txt"):
    return c.post("/api/documents", data={"file": (io.BytesIO(data), name)}, content_type="multipart/form-data")


def two_users(app):
    a, b = app.test_client(), app.test_client()
    reg(a, "alice"); login(a, "alice"); reg(b, "bob"); login(b, "bob")
    return a, b


def blob_files(app):
    return glob.glob(os.path.join(app.config["STORAGE_DIR"], "*.enc"))


def test_roundtrip_list_and_headers(app):
    a, _ = two_users(app)
    r = up(a); assert r.status_code == 201
    did = r.get_json()["id"]
    d = a.get(f"/api/documents/{did}")
    assert d.status_code == 200 and d.data == SECRET
    assert "salaries.txt" in d.headers["Content-Disposition"]
    lst = a.get("/api/documents").get_json()
    assert lst[0]["name"] == "salaries.txt" and lst[0]["permission"] == "owner"
    assert a.get(f"/api/documents/{did}/verify").get_json() == {"integrity": "ok"}


def test_storage_exposure_reveals_nothing(app):
    a, _ = two_users(app)
    up(a)
    raw = b"".join(open(p, "rb").read() for p in blob_files(app))
    assert SECRET not in raw and b"salary" not in raw
    assert not any("salaries" in os.path.basename(p) for p in blob_files(app))   # filename not on disk
    con = sqlite3.connect(app.config["DATABASE"])
    dump = "\n".join(con.iterdump()).encode()
    assert b"salaries" not in dump and b"salary" not in dump                      # nor in DB


def test_other_user_and_anonymous_denied(app):
    a, b = two_users(app)
    did = up(a).get_json()["id"]
    assert app.test_client().get(f"/api/documents/{did}").status_code == 401
    assert b.get(f"/api/documents/{did}").status_code == 404
    assert b.get(f"/api/documents/{did}/verify").status_code == 404
    assert b.delete(f"/api/documents/{did}").status_code == 404
    assert b.get("/api/documents").get_json() == []
    assert a.get(f"/api/documents/{did}").status_code == 200                      # still intact


def test_identifier_manipulation(app):
    a, b = two_users(app)
    did = up(a).get_json()["id"]
    for bad in ["1", "../../etc/passwd", did[:-1] + ("1" if did[-1] == "0" else "0"), "00000000-0000-0000-0000-000000000000", "%2e%2e"]:
        assert b.get(f"/api/documents/{bad}").status_code == 404
    with app.app_context():
        n = get_db().execute("SELECT COUNT(*) c FROM audit_log WHERE action='access_denied'").fetchone()["c"]
        assert n == 4        # '../../etc/passwd' is rejected earlier by URL routing (never reaches the handler)


def test_tampered_blob_detected(app):
    a, _ = two_users(app)
    did = up(a).get_json()["id"]
    p = blob_files(app)[0]
    b = bytearray(open(p, "rb").read()); b[20] ^= 0x01; open(p, "wb").write(bytes(b))
    assert a.get(f"/api/documents/{did}").status_code == 409
    assert a.get(f"/api/documents/{did}/verify").status_code == 409
    with app.app_context():
        assert get_db().execute("SELECT COUNT(*) c FROM audit_log WHERE action='integrity_failure'").fetchone()["c"] == 2


def test_blob_swap_detected_even_if_db_hash_forged(app):
    a, _ = two_users(app)
    d1 = up(a, b"doc one").get_json()["id"]; d2 = up(a, b"doc two").get_json()["id"]
    from app.crypto import sha256_hex
    p1, p2 = [os.path.join(app.config["STORAGE_DIR"], d + ".enc") for d in (d1, d2)]
    blob2 = open(p2, "rb").read(); open(p1, "wb").write(blob2)
    with app.app_context():                                # attacker also fixes the DB fingerprint
        db = get_db(); db.execute("UPDATE documents SET ciphertext_sha256=? WHERE id=?", (sha256_hex(blob2), d1)); db.commit()
    assert a.get(f"/api/documents/{d1}").status_code == 409   # GCM key/AAD binding still catches it


def test_delete_is_owner_only_and_cryptographic(app):
    a, b = two_users(app)
    did = up(a).get_json()["id"]
    assert a.delete(f"/api/documents/{did}").status_code == 200
    assert blob_files(app) == []
    assert a.get(f"/api/documents/{did}").status_code == 404
    with app.app_context():
        assert get_db().execute("SELECT COUNT(*) c FROM document_access").fetchone()["c"] == 0


def test_validation(app):
    a, _ = two_users(app)
    assert a.post("/api/documents", data={}, content_type="multipart/form-data").status_code == 400
    assert up(a, b"").status_code == 400
    r = up(a, b"x", "..\\..\\evil/../name.txt"); assert r.get_json()["name"] == "name.txt"
    app.config["MAX_CONTENT_LENGTH"] = 100
    assert up(a, b"A" * 500).status_code == 413


def test_audit_trail_for_documents(app):
    a, _ = two_users(app)
    did = up(a).get_json()["id"]; a.get(f"/api/documents/{did}"); a.delete(f"/api/documents/{did}")
    with app.app_context():
        db = get_db()
        acts = [r["action"] for r in db.execute("SELECT action FROM audit_log")]
        assert {"upload", "download", "delete"} <= set(acts)
        assert verify_chain(db) == (True, None)
        assert SECRET.decode() not in " ".join(str(tuple(r)) for r in db.execute("SELECT * FROM audit_log"))
