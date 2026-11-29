#!/usr/bin/env python3
"""Adversarial demonstration (Part 3) -- runs ONLY against this application, in a temporary
directory, using controlled test accounts and dummy data. Nothing external is touched.

    python security_demo.py            # runs 7 required scenarios + 2 bonus, writes SECURITY_TEST_REPORT.md

For each scenario it records: threat + asset, steps, expected vs actual behaviour, evidence,
and limitations. Every expectation is checked programmatically (MISMATCH => non-zero exit).
"""
import os, sys, io, shutil, sqlite3, tempfile, glob, hashlib, time
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)

PW = "Demo-Passw0rd-Strong!"
SECRET_TEXT = b"CONFIDENTIAL: Q3 merger plan - acquire AcmeCorp for 4.2M"
SECRET_NAME = "merger_plan_Q3.txt"


# ------------------------------------------------------------------ helpers
class Browser:
    """Test client that behaves like the real UI: fetches a CSRF token and sends it on unsafe requests."""
    def __init__(self, app):
        self.c = app.test_client()
        self.t = self.c.get("/api/auth/csrf").get_json()["csrf"]

    def _req(self, m, url, **kw):
        hdr = kw.pop("headers", {})
        hdr.setdefault("X-CSRF-Token", self.t)
        r = getattr(self.c, m)(url, headers=hdr, **kw)
        if url.endswith("/login") and r.status_code == 200:
            self.t = r.get_json()["csrf"]
        return r

    def get(self, u, **k): return self._req("get", u, **k)
    def post(self, u, **k): return self._req("post", u, **k)
    def put(self, u, **k): return self._req("put", u, **k)
    def delete(self, u, **k): return self._req("delete", u, **k)

    def signup(self, user):
        self.post("/api/auth/register", json={"username": user, "password": PW})
        return self.post("/api/auth/login", json={"username": user, "password": PW})

    def upload(self, data=SECRET_TEXT, name=SECRET_NAME):
        return self.post("/api/documents", data={"file": (io.BytesIO(data), name)}, content_type="multipart/form-data")

    def replace(self, did, data):
        return self.put(f"/api/documents/{did}", data={"file": (io.BytesIO(data), "x")}, content_type="multipart/form-data")

    def share(self, did, user, perm="viewer", **kw):
        return self.post(f"/api/documents/{did}/share", json={"username": user, "permission": perm, **kw})


class Scenario:
    def __init__(self, sid, title, threat, asset, steps, expected, limitation, bonus=False):
        self.sid, self.title, self.threat, self.asset = sid, title, threat, asset
        self.steps, self.expected, self.limitation, self.bonus = steps, expected, limitation, bonus
        self.evidence, self.ok, self.actual = [], True, ""

    def line(self, text):
        self.evidence.append(text)
        print("     " + text)

    def check(self, label, actual, expected, note=""):
        good = actual == expected
        self.ok = self.ok and good
        self.line(f"{label}: expected={expected!r} actual={actual!r} [{'OK' if good else 'MISMATCH'}]{' - ' + note if note else ''}")
        return good


def audit_tail(dbpath, n=6, action=None):
    con = sqlite3.connect(dbpath); con.row_factory = sqlite3.Row
    q = "SELECT id, action, target, outcome, actor_id FROM audit_log" + (" WHERE action=?" if action else "") + " ORDER BY id DESC LIMIT ?"
    rows = con.execute(q, ([action] if action else []) + [n]).fetchall(); con.close()
    return [f"audit #{r['id']}: actor={r['actor_id']} action={r['action']} target={str(r['target'])[:13]} outcome={r['outcome']}" for r in reversed(rows)]


def count_audit(dbpath, action):
    con = sqlite3.connect(dbpath)
    n = con.execute("SELECT COUNT(*) FROM audit_log WHERE action=?", (action,)).fetchone()[0]; con.close(); return n


def _read(path):
    with open(path, "rb") as fh:
        return fh.read()


def blob_files(storage):
    return sorted(glob.glob(os.path.join(storage, "*.enc")))


# ------------------------------------------------------------------ scenarios
def s1_unauthorized(ctx):
    s = Scenario("1", "Unauthorized document access",
                 "A logged-in user (Bob) or an anonymous visitor tries to read a document they have no permission for.",
                 "Alice's confidential document (contents and filename).",
                 ["Alice uploads a confidential document.", "Anonymous client requests it.", "Bob (authenticated, no grant) requests it, its /verify and the listing.",
                  "Compare the response for the real-but-forbidden ID with a non-existent ID.", "Inspect the audit trail."],
                 "401 for anonymous; 404 for Bob (identical to a non-existent document); nothing leaked; denied attempts audited.",
                 "A user who already knows a valid ID learns nothing, but Alice's account itself is a single point of failure: if her password is stolen, her documents are exposed (mitigate with MFA - not implemented).")
    alice, bob, anon = ctx["alice"], ctx["bob"], Browser(ctx["app"])
    did = alice.upload().get_json()["id"]; ctx["alice_doc"] = did
    s.line(f"Alice uploaded document id={did}")
    s.check("Anonymous GET", anon.get(f"/api/documents/{did}").status_code, 401)
    r_real = bob.get(f"/api/documents/{did}")
    r_fake = bob.get("/api/documents/00000000-0000-4000-8000-000000000000")
    s.check("Bob GET (real ID, no grant)", r_real.status_code, 404)
    s.check("Response identical to non-existent ID (no existence oracle)", r_real.get_json() == r_fake.get_json(), True)
    s.check("Bob GET /verify", bob.get(f"/api/documents/{did}/verify").status_code, 404)
    s.check("Bob's document list is empty", bob.get("/api/documents").get_json(), [])
    s.check("Response body leaks no content/filename", SECRET_NAME.encode() in r_real.data or b"merger" in r_real.data, False)
    s.check("Owner can still read", alice.get(f"/api/documents/{did}").data, SECRET_TEXT)
    for l in audit_tail(ctx["db"], 3, "access_denied"): s.line("evidence: " + l)
    s.actual = "Bob and the anonymous client were refused; both denials were uninformative and the attempts were logged."
    return s


def s2_identifier(ctx):
    s = Scenario("2", "Identifier manipulation (IDOR)",
                 "Bob edits the document ID in requests (guessing, incrementing, case-changing, path traversal) and tries other verbs on Alice's ID.",
                 "Any document belonging to another user.",
                 ["Bob uploads his own document (control: his own ID works).", "Bob requests altered/guessed IDs for GET.",
                  "Bob uses Alice's real ID with PUT, DELETE, share, shares-list and /verify.", "Check Alice's document is unchanged."],
                 "All manipulated requests denied with 404 (no information about existence); Bob's own ID works; Alice's data untouched.",
                 "IDs are random 122-bit UUIDs so guessing is infeasible, but authorization - not ID secrecy - is what protects data; an ID leaked in a URL/log gives no access by itself.")
    alice, bob, did = ctx["alice"], ctx["bob"], ctx["alice_doc"]
    mine = bob.upload(b"bob's own note", "note.txt").get_json()["id"]
    s.check("Control: Bob GET his own doc", bob.get(f"/api/documents/{mine}").status_code, 200)
    last = "1" if did[-1] == "0" else "0"
    probes = {"last hex digit changed": did[:-1] + last, "sequential '1'": "1", "sequential '2'": "2",
              "path traversal": "..%2f..%2fetc%2fpasswd", "UPPERCASE real ID": did.upper(),
              "null UUID": "00000000-0000-0000-0000-000000000000", "SQL-ish": "x' OR '1'='1"}
    for label, pid in probes.items():
        s.check(f"GET {label}", bob.get(f"/api/documents/{pid}").status_code, 404)
    s.check("PUT with Alice's ID", bob.replace(did, b"hacked").status_code, 404)
    s.check("DELETE with Alice's ID", bob.delete(f"/api/documents/{did}").status_code, 404)
    s.check("share with Alice's ID", bob.share(did, "bob").status_code, 404)
    s.check("shares-list with Alice's ID", bob.get(f"/api/documents/{did}/shares").status_code, 404)
    s.check("Alice's document unchanged", alice.get(f"/api/documents/{did}").data, SECRET_TEXT)
    s.line(f"evidence: {count_audit(ctx['db'], 'access_denied') + count_audit(ctx['db'], 'delete_denied')} denied attempts recorded in the audit log so far")
    s.actual = "Every manipulated identifier was denied; no data changed or leaked."
    return s


def s3_storage(ctx):
    from app import crypto
    s = Scenario("3", "Storage exposure",
                 "An attacker obtains a copy of the blob directory and the SQLite database (stolen backup / disk image) but has no user password.",
                 "Document contents, filenames, document keys, user private keys.",
                 ["Copy STORAGE_DIR and the database file as the attacker.", "Search all bytes for known plaintext and the filename.",
                  "Inspect what the database exposes.", "Try a password-guessing attack on a user's wrapped private key and measure cost.",
                  "Try to decrypt a blob with a random key."],
                 "No plaintext or filename anywhere; attacker learns only metadata; private keys are protected by Argon2id-derived keys.",
                 "Metadata still leaks (count, sizes, timestamps, who shares with whom, usernames). Offline password guessing is possible - security of private keys depends on password strength and the Argon2id cost (the per-guess time is shown above). Server-side encryption also means a fully compromised RUNNING server (memory) could see plaintext of logged-in users' documents; true end-to-end encryption would need client-side crypto.")
    loot = tempfile.mkdtemp(prefix="attacker_loot_")
    shutil.copytree(ctx["storage"], os.path.join(loot, "blobs")); shutil.copy(ctx["db"], loot)
    raw = b"".join(_read(p) for p in glob.glob(os.path.join(loot, "blobs", "*")))
    con = sqlite3.connect(os.path.join(loot, os.path.basename(ctx["db"]))); con.row_factory = sqlite3.Row
    dump = "\n".join(con.iterdump()).encode()
    s.line(f"attacker obtained {len(blob_files(ctx['storage']))} blob file(s), {len(raw)} bytes; first 24 bytes of one blob: {raw[:24].hex()}")
    s.check("plaintext found in blobs", SECRET_TEXT[:12] in raw or b"merger" in raw, False)
    s.check("filename found in blob dir names", any(SECRET_NAME in os.path.basename(p) for p in glob.glob(os.path.join(loot, 'blobs', '*'))), False)
    s.check("filename/plaintext found in DB dump", SECRET_NAME.encode() in dump or b"merger" in dump or b"AcmeCorp" in dump, False)
    d = con.execute("SELECT id, owner_id, size_bytes, created_at FROM documents LIMIT 1").fetchone()
    s.line(f"CAN learn (metadata): doc {d['id'][:8]}.. owner_id={d['owner_id']} size={d['size_bytes']}B created={d['created_at']}")
    s.line(f"CAN learn: usernames {[r[0] for r in con.execute('SELECT username FROM users')]} and sharing structure ({con.execute('SELECT COUNT(*) FROM document_access').fetchone()[0]} grants)")
    u = con.execute("SELECT * FROM users WHERE username='alice'").fetchone()
    s.line(f"CANNOT read: pw verifier = {u['pw_hash'][:34]}...  (Argon2id), private key stored as {len(u['enc_private_key'])}B AES-GCM ciphertext")
    t0 = time.time(); guesses = ["password", "123456789012", "letmein-letmein", "alice-alice-alice", "qwertyuiop12"]
    cracked = False
    for g in guesses:
        try:
            crypto.unlock_private_key(crypto.derive_kek(g, u["kdf_salt"]), u["enc_private_key"], b"alice"); cracked = True
        except crypto.CryptoError:
            pass
    per = (time.time() - t0) / len(guesses)
    s.check("dictionary guesses that unlocked Alice's key", cracked, False)
    s.line(f"cost: ~{per*1000:.0f} ms per offline guess (memory-hard Argon2id, 64 MiB) -> ~{86400/per:,.0f} guesses/day/core")
    blob = open(blob_files(ctx["storage"])[0], "rb").read()
    try:
        crypto.aead_decrypt(os.urandom(32), blob, b"x"); broke = True
    except crypto.CryptoError:
        broke = False
    s.check("blob decrypted with a random key", broke, False)
    con.close()                                   # Windows cannot delete files that are still open
    shutil.rmtree(loot, ignore_errors=True)
    s.actual = "Attacker obtained only metadata; contents, filenames and keys stayed confidential."
    return s


def s4_modification(ctx):
    from app import crypto
    s = Scenario("4", "Document modification outside the application",
                 "An attacker with write access to storage alters, truncates, swaps or rolls back a stored blob.",
                 "Integrity of stored documents.",
                 ["Upload a document; flip one bit in its blob -> download.", "Truncate the blob -> download.",
                  "Swap in another document's blob AND forge the DB fingerprint -> download.",
                  "Replace the current version with an older valid blob (rollback), first with DB intact, then with DB hash forged.",
                  "Check the audit log for integrity_failure events."],
                 "Bit-flip, truncation and swap are detected (409 + audit event); rollback is detected unless the attacker also forges the DB fingerprint (documented limitation).",
                 "ROLLBACK + forged DB hash is accepted: the old blob is a genuinely valid ciphertext under the same key/ID. Mitigation: keep a version counter/signature outside the attacker's reach (HSM/remote signed manifest or append-only ledger) - not implemented. Attackers who can write the DB can also cause denial of service by deleting blobs.")
    alice = ctx["alice"]
    did = alice.upload(b"original version one", "v.txt").get_json()["id"]
    path = os.path.join(ctx["storage"], did + ".enc"); orig = open(path, "rb").read()
    b = bytearray(orig); b[20] ^= 1; open(path, "wb").write(bytes(b))
    s.check("download after 1-bit flip", alice.get(f"/api/documents/{did}").status_code, 409, "GCM tag + SHA-256 mismatch")
    open(path, "wb").write(orig[: len(orig) // 2])
    s.check("download after truncation", alice.get(f"/api/documents/{did}").status_code, 409)
    open(path, "wb").write(orig)
    s.check("download after restoring original", alice.get(f"/api/documents/{did}").data, b"original version one")
    other = alice.upload(b"a different document", "o.txt").get_json()["id"]
    oblob = open(os.path.join(ctx["storage"], other + ".enc"), "rb").read()
    open(path, "wb").write(oblob)
    con = sqlite3.connect(ctx["db"]); con.execute("UPDATE documents SET ciphertext_sha256=? WHERE id=?", (crypto.sha256_hex(oblob), did)); con.commit()
    s.check("download after blob swap + FORGED DB hash", alice.get(f"/api/documents/{did}").status_code, 409, "AES-GCM key + doc-id binding still fails")
    # restore consistent v1 then create v2 then roll back
    open(path, "wb").write(orig); con.execute("UPDATE documents SET ciphertext_sha256=? WHERE id=?", (crypto.sha256_hex(orig), did)); con.commit()
    alice.replace(did, b"updated version two")
    s.check("current content is v2", alice.get(f"/api/documents/{did}").data, b"updated version two")
    open(path, "wb").write(orig)                                  # attacker restores the old blob only
    s.check("rollback to v1 (DB hash intact)", alice.get(f"/api/documents/{did}").status_code, 409)
    con.execute("UPDATE documents SET ciphertext_sha256=? WHERE id=?", (crypto.sha256_hex(orig), did)); con.commit(); con.close()
    r = alice.get(f"/api/documents/{did}")
    s.check("rollback to v1 + forged DB hash", (r.status_code, r.data), (200, b"original version one"),
            "KNOWN LIMITATION: attacker with DB+storage write access can roll back undetected")
    for l in audit_tail(ctx["db"], 4, "integrity_failure"): s.line("evidence: " + l)
    s.actual = "Direct tampering and swapping were detected; rollback with a forged fingerprint is a documented residual risk."
    return s


def s5_privilege(ctx):
    s = Scenario("5", "Privilege misuse",
                 "Users attempt operations beyond their role: a viewer modifies/deletes/shares; a normal user calls admin APIs; signup tries to self-assign admin; an admin tries to read or delete user data.",
                 "Authorization boundaries (RBAC + per-document roles).",
                 ["Alice shares a doc with Bob as VIEWER.", "Bob tries replace, delete, re-share, list shares.", "Bob calls admin endpoints.",
                  "Register with role=admin in the payload.", "Admin tries to read, delete and share Alice's document; admin metadata view is inspected."],
                 "Viewer actions -> 403 (logged as privilege_denied); admin APIs -> 403 for users; mass-assignment ignored; admin cannot read contents.",
                 "Alice (owner) can still share onward to anyone with a valid account - the system cannot stop a legitimate recipient from copying what they can read. Admin can still delete (takedown) documents; that is audited but is a power that must be organisationally controlled.")
    alice, bob, adm, did = ctx["alice"], ctx["bob"], ctx["admin"], ctx["alice_doc"]
    s.check("Alice shares as viewer", alice.share(did, "bob", "viewer").status_code, 200)
    s.check("Bob (viewer) reads", bob.get(f"/api/documents/{did}").data, SECRET_TEXT)
    s.check("Bob PUT (replace)", bob.replace(did, b"x").status_code, 403)
    s.check("Bob DELETE", bob.delete(f"/api/documents/{did}").status_code, 403)
    s.check("Bob re-share to carol", bob.share(did, "carol").status_code, 403)
    s.check("Bob list shares", bob.get(f"/api/documents/{did}/shares").status_code, 403)
    s.check("Bob GET /api/admin/users", bob.get("/api/admin/users").status_code, 403)
    s.check("Bob GET /api/admin/audit", bob.get("/api/admin/audit").status_code, 403)
    s.check("Anonymous GET /api/admin/users", Browser(ctx["app"]).get("/api/admin/users").status_code, 401)
    mallory = Browser(ctx["app"])
    mallory.post("/api/auth/register", json={"username": "mallory", "password": PW, "role": "admin"})
    _c = sqlite3.connect(ctx["db"]); role = _c.execute("SELECT role FROM users WHERE username='mallory'").fetchone()[0]; _c.close()
    s.check("role of account registered with role=admin", role, "user")
    s.check("Admin GET Alice's doc", adm.get(f"/api/documents/{did}").status_code, 404)
    s.check("Admin DELETE via owner route", adm.delete(f"/api/documents/{did}").status_code, 404)
    s.check("Admin share Alice's doc to self", adm.share(did, "root").status_code, 404)
    meta = adm.get("/api/admin/documents").get_json()
    s.check("admin metadata exposes filename/content", any(k in str(meta) for k in ("merger", "name", "wrapped")), False)
    s.check("Alice's document still intact", alice.get(f"/api/documents/{did}").data, SECRET_TEXT)
    s.line(f"evidence: privilege_denied events logged = {count_audit(ctx['db'], 'privilege_denied')}")
    for l in audit_tail(ctx["db"], 3, "privilege_denied"): s.line("evidence: " + l)
    s.actual = "Every out-of-role operation was refused server-side; admin retained account/metadata powers but not content access."
    return s


def s6_revocation(ctx):
    from app import crypto
    from app.sessions import STORE
    s = Scenario("6", "Access after permission revocation",
                 "A user whose access was revoked (or expired) keeps trying to read the document, or reuses the document key they once held.",
                 "Confidentiality of the document after the share ends.",
                 ["Alice shares with Bob (editor) and Carol (viewer, 60 s expiry).", "Bob downloads a copy while authorized and records his wrapped key.",
                  "Alice revokes Bob (key rotation).", "Bob retries with his still-active login session.", "Try Bob's old document key on the new blob.",
                  "Force-expire Carol's grant and retry."],
                 "After revocation Bob gets 404; old key no longer decrypts the stored blob; expired grant refused; Alice unaffected.",
                 "Revocation cannot recall data already downloaded: Bob's saved copy stays readable (shown below). Rotating the key protects only the stored version; a backup of the DB+old blob taken earlier, combined with Bob's private key, could still open the older blob. Use short expiries and DLP/watermarking for stronger control.")
    alice, bob, carol = ctx["alice"], ctx["bob"], ctx["carol"]
    did = alice.upload(b"project Falcon launch date: 14 March", "falcon.txt").get_json()["id"]
    alice.share(did, "bob", "editor"); alice.share(did, "carol", "viewer", expires_in_seconds=60)
    con = sqlite3.connect(ctx["db"]); con.row_factory = sqlite3.Row
    bob_id = con.execute("SELECT id FROM users WHERE username='bob'").fetchone()["id"]
    wrapped = con.execute("SELECT wrapped_dek FROM document_access WHERE document_id=? AND user_id=?", (did, bob_id)).fetchone()["wrapped_dek"]
    bob_key = [v["key"] for v in STORE._s.values() if v["user_id"] == bob_id][-1]
    old_dek = crypto.unwrap_key(bob_key, wrapped)
    old_blob = open(os.path.join(ctx["storage"], did + ".enc"), "rb").read()
    saved_copy = bob.get(f"/api/documents/{did}").data
    s.check("Bob reads while authorized", saved_copy, b"project Falcon launch date: 14 March")
    r = alice.delete(f"/api/documents/{did}/share/bob")
    s.check("Alice revokes Bob (key rotated)", r.get_json().get("key_rotated"), True)
    s.check("Bob GET after revocation", bob.get(f"/api/documents/{did}").status_code, 404)
    s.check("Bob's login session is still valid", bob.get("/api/auth/me").status_code, 200)
    s.check("revoked document no longer appears in Bob's list", did in [d["id"] for d in bob.get("/api/documents").get_json()], False)
    s.check("Bob PUT after revocation", bob.replace(did, b"x").status_code, 404)
    new_blob = open(os.path.join(ctx["storage"], did + ".enc"), "rb").read()
    s.check("stored blob changed by rotation", new_blob != old_blob, True)
    try:
        crypto.aead_decrypt(old_dek, new_blob, did.encode()); opened = True
    except crypto.CryptoError:
        opened = False
    s.check("Bob's OLD document key decrypts the NEW blob", opened, False)
    s.check("Carol (not revoked) still reads after key rotation", carol.get(f"/api/documents/{did}").status_code, 200)
    con.execute("UPDATE document_access SET expires_at=? WHERE document_id=? AND user_id != (SELECT owner_id FROM documents WHERE id=?)", (time.time() - 1, did, did)); con.commit(); con.close()
    s.check("Carol GET after her grant expired", carol.get(f"/api/documents/{did}").status_code, 404, "expiry enforced server-side on every request")
    s.check("Alice unaffected", alice.get(f"/api/documents/{did}").status_code, 200)
    s.line(f"LIMITATION shown: Bob's already-downloaded copy is still readable: {saved_copy!r}")
    for l in audit_tail(ctx["db"], 4, "revoke"): s.line("evidence: " + l)
    s.actual = "Server access ended immediately and the old key became useless; data already exfiltrated before revocation cannot be recalled."
    return s


def s7_audit(ctx):
    from app.audit import verify_chain, get_anchor, check_anchor, _canonical
    s = Scenario("7", "Audit tampering",
                 "An insider or attacker edits or deletes audit records to hide their actions, or forges a replacement history.",
                 "Integrity and completeness of the audit trail.",
                 ["Attempt UPDATE/DELETE through the normal DB connection.", "Attacker with raw file access drops the trigger and edits a record.",
                  "Same, but deletes a middle record.", "Forge a 'clean' history recomputing hashes WITHOUT the server's HMAC key.",
                  "Delete the newest records (tail truncation) with and without a previously saved off-server anchor."],
                 "Normal edits blocked by triggers; edits/deletes/forgeries detected by the HMAC chain; tail truncation detected via the off-server anchor.",
                 "If the attacker steals BOTH the database and the HMAC key (stored in instance/), they can forge a valid chain - protect the key separately (OS keyring/HSM/remote logging). Tail truncation is only detectable if the anchor is stored off-server and checked; detection is not prevention - log shipping to a remote append-only system is the stronger control.")
    app = ctx["app"]; work = tempfile.mkdtemp(prefix="audit_attack_")
    live = sqlite3.connect(ctx["db"]); live.row_factory = sqlite3.Row
    with app.app_context():
        s.check("baseline chain valid", verify_chain(live), (True, None))
    anchor = None
    with app.app_context():
        anchor = get_anchor(live)
    n_rows = live.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
    s.line(f"{n_rows} audit records; anchor saved off-server: {anchor[:22]}...")
    for label, sql in (("UPDATE via normal connection", "UPDATE audit_log SET outcome='success' WHERE id=3"), ("DELETE via normal connection", "DELETE FROM audit_log WHERE id=3")):
        try:
            live.execute(sql); blocked = False
        except sqlite3.DatabaseError as e:
            blocked = "append-only" in str(e)
        s.check(label + " blocked by trigger", blocked, True)
    live.close()

    def tampered(name):
        p = os.path.join(work, name); shutil.copy(ctx["db"], p)
        c = sqlite3.connect(p); c.row_factory = sqlite3.Row
        c.executescript("DROP TRIGGER audit_no_update; DROP TRIGGER audit_no_delete;"); return c

    c = tampered("edit.db"); c.execute("UPDATE audit_log SET actor_id=1, action='login' WHERE id=5"); c.commit()
    with app.app_context(): s.check("edited record (id 5) detected", verify_chain(c), (False, 5))
    c.close()
    c = tampered("mid.db"); c.execute("DELETE FROM audit_log WHERE id=4"); c.commit()
    with app.app_context(): ok, bad = verify_chain(c)
    s.check("deleted middle record detected", (ok, bad), (False, 5), "chain breaks at the record after the gap")
    c.close()
    c = tampered("forge.db")
    c.execute("UPDATE audit_log SET action='nothing_to_see' WHERE id=6")
    prev = c.execute("SELECT entry_hash FROM audit_log WHERE id=5").fetchone()[0]
    for r in c.execute("SELECT * FROM audit_log WHERE id>=6 ORDER BY id").fetchall():
        h = hashlib.sha256((prev + _canonical(r["ts"], r["actor_id"], r["action"], r["target"], r["outcome"], r["ip"], r["detail"])).encode()).hexdigest()
        c.execute("UPDATE audit_log SET prev_hash=?, entry_hash=? WHERE id=?", (prev, h, r["id"])); prev = h
    c.commit()
    with app.app_context(): s.check("forged chain (no HMAC key) detected", verify_chain(c), (False, 6))
    c.close()
    c = tampered("tail.db"); c.execute("DELETE FROM audit_log WHERE id > ?", (n_rows - 3,)); c.commit()
    with app.app_context():
        s.check("tail truncation caught by chain alone", verify_chain(c), (True, None), "KNOWN LIMITATION of chains - hence the anchor")
        s.check("tail truncation caught by off-server anchor", check_anchor(c, anchor), False)
    c.close(); shutil.rmtree(work, ignore_errors=True)
    s.actual = "Direct edits were blocked; offline edits, deletions and forgeries were detected; tail truncation is detected with the anchor."
    return s


def b1_csrf(ctx):
    s = Scenario("B1", "Cross-site request forgery (bonus)",
                 "A malicious website makes the victim's browser send a state-changing request to the app using the victim's session cookie.",
                 "Any state-changing action (delete, share, revoke).",
                 ["Alice is logged in; the forged request carries her cookie but no CSRF token.", "Repeat with a forged token.", "Repeat with a valid token but a foreign Origin header."],
                 "All forged requests rejected with 403; document survives.", "Relies on the browser enforcing Origin/same-origin policy and SameSite cookies; an XSS bug would bypass CSRF defences, hence the strict CSP.", bonus=True)
    alice = ctx["alice"]; did = alice.upload(b"csrf target", "c.txt").get_json()["id"]
    for label, hdr in (("no token", {"X-CSRF-Token": ""}), ("forged token", {"X-CSRF-Token": "forged"}), ("valid token + evil Origin", {"Origin": "https://evil.example"})):
        s.check(f"DELETE with {label}", alice.delete(f"/api/documents/{did}", headers=hdr).status_code, 403)
    s.check("document survived", alice.get(f"/api/documents/{did}").status_code, 200)
    for l in audit_tail(ctx["db"], 2, "csrf_failure"): s.line("evidence: " + l)
    s.actual = "All forged requests were rejected."
    return s


def b2_bruteforce(ctx):
    s = Scenario("B2", "Online password guessing (bonus)",
                 "An attacker repeatedly guesses a victim's password through the login API.", "User accounts.",
                 ["Send repeated wrong passwords for one account.", "Then try the CORRECT password.", "Compare messages for unknown vs. existing user."],
                 "Generic error messages; account locks after the configured failures, even the correct password is then refused.",
                 "Lockout can be abused for denial of service against a known username; admin unlock exists, and per-IP rate limiting reduces the blast radius.", bonus=True)
    app = ctx["app"]; victim = Browser(app); victim.signup("victim")
    atk = Browser(app)
    r_known = atk.post("/api/auth/login", json={"username": "victim", "password": "wrong-guess-1"})
    r_unknown = atk.post("/api/auth/login", json={"username": "nosuchuser", "password": "wrong-guess-1"})
    s.check("same error for existing vs unknown user", r_known.get_json() == r_unknown.get_json(), True)
    for _ in range(app.config["MAX_FAILED_LOGINS"] - 1):
        atk.post("/api/auth/login", json={"username": "victim", "password": "wrong-guess-1"})
    s.check("correct password after lockout threshold", atk.post("/api/auth/login", json={"username": "victim", "password": PW}).status_code, 401)
    s.line(f"evidence: failed login events = {count_audit(ctx['db'], 'login')} (successes + failures), no password ever written to the log")
    s.actual = "Account locked; correct password refused during lockout."
    return s


# ------------------------------------------------------------------ report
def write_report(results, path):
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    L = ["# Security Testing Report", "", f"*Generated by `security_demo.py` on {now}. All tests ran against this application only, using controlled test accounts and dummy data in a temporary directory.*", "",
         "## Summary", "", "| # | Scenario | Result |", "|---|---|---|"]
    for s in results:
        L.append(f"| {s.sid} | {s.title} | {'PASS' if s.ok else 'FAIL'} |")
    L += ["", "**Test environment:** Flask test client driving the real application (CSRF protection enabled, SQLite, AES-256-GCM / RSA-3072-OAEP / Argon2id).", ""]
    for s in results:
        L += [f"## Scenario {s.sid}: {s.title}", "", f"**Threat:** {s.threat}", "", f"**Asset targeted:** {s.asset}", "", "**Steps followed:**", ""]
        L += [f"{i}. {st}" for i, st in enumerate(s.steps, 1)]
        L += ["", f"**Expected behaviour:** {s.expected}", "", f"**Actual behaviour:** {s.actual}", "", f"**Result:** {'PASS' if s.ok else 'FAIL'}", "", "**Evidence (test output):**", "", "```"]
        L += s.evidence + ["```", "", f"**Limitations and how to address them:** {s.limitation}", ""]
    L += ["## Screenshot checklist (add to the submitted report)", "",
          "- Scenario 1/2: Bob's browser showing the 404 error toast and an empty document list; admin audit page filtered on `access_denied`.",
          "- Scenario 3: terminal output of this script's Scenario 3 section, plus `hexdump -C instance/blobs/<file>.enc | head`.",
          "- Scenario 4: the UI error toast 'Document failed integrity verification' and the `integrity_failure` audit rows.",
          "- Scenario 5: Bob's 403 messages and the Admin page (metadata only).",
          "- Scenario 6: Share dialog before/after Revoke, and Bob's list becoming empty.",
          "- Scenario 7: output of `python manage.py verify-audit <anchor>` before and after tampering the DB file.", ""]
    open(path, "w", encoding="utf-8").write("\n".join(L))


def run(write=True):
    saved = {k: os.environ.get(k) for k in ("DMS_SECRET_KEY", "DMS_AUDIT_KEY")}
    os.environ["DMS_SECRET_KEY"] = "demo-only-secret-key-not-for-production"
    os.environ["DMS_AUDIT_KEY"] = "demo-only-audit-hmac-key-not-for-production"
    from app import create_app
    from app.auth import create_user
    from app.sessions import STORE
    from app.db import get_db
    STORE._s.clear()
    tmp = tempfile.mkdtemp(prefix="dms_demo_")
    db, storage = os.path.join(tmp, "demo.sqlite3"), os.path.join(tmp, "blobs")
    app = create_app({"DATABASE": db, "STORAGE_DIR": storage, "TESTING": True, "CSRF_ENABLED": True, "RATELIMIT_ENABLED": False, "MAX_FAILED_LOGINS": 4})
    print("Setting up controlled test accounts (alice, bob, carol, root[admin]) - generating RSA keys...")
    ctx = {"app": app, "db": db, "storage": storage}
    for name in ("alice", "bob", "carol"):
        b = Browser(app); r = b.signup(name); assert r.status_code == 200, r.data; ctx[name] = b
    with app.app_context():
        create_user(get_db(), "root", PW, role="admin")
    ctx["admin"] = Browser(app); assert ctx["admin"].post("/api/auth/login", json={"username": "root", "password": PW}).status_code == 200

    results = []
    for fn in (s1_unauthorized, s2_identifier, s3_storage, s4_modification, s5_privilege, s6_revocation, s7_audit, b1_csrf, b2_bruteforce):
        print(f"\n== {fn.__name__} ==")
        sc = fn(ctx); results.append(sc)
        print(f"   RESULT: {'PASS' if sc.ok else 'FAIL'}")
    if write:
        out = os.path.join(ROOT, "SECURITY_TEST_REPORT.md"); write_report(results, out); print(f"\nReport written to {out}")
    print("\nSUMMARY: " + ", ".join(f"{s.sid}={'PASS' if s.ok else 'FAIL'}" for s in results))
    shutil.rmtree(tmp, ignore_errors=True)
    for k, v in saved.items():
        if v is None: os.environ.pop(k, None)
        else: os.environ[k] = v
    return all(s.ok for s in results)


if __name__ == "__main__":
    sys.exit(0 if run() else 1)
