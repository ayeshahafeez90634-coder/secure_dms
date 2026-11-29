"""Encrypted document storage.

Protection happens on the server, in memory, BEFORE anything touches disk:
    plaintext --AES-256-GCM(DEK, aad=doc_id)--> blob file  (random UUID name, no original filename)
    DEK       --RSA-OAEP(owner public key)---> document_access.wrapped_dek
    filename  --AES-256-GCM(DEK)------------> documents.display_name (encrypted too)
Plaintext is never written to disk or to temp files, and never logged.
What an attacker with storage+DB access (but no user password) learns: number of documents,
approximate sizes, upload times, which user ids hold access. NOT contents or filenames.
"""
import os, re, uuid, base64
from datetime import datetime, timezone
from urllib.parse import quote
from flask import Blueprint, request, jsonify, g, current_app, Response
from .db import get_db
from .auth import login_required
from .access import get_grant, valid_doc_id, LEVEL
from .audit import log_event
from . import crypto

bp = Blueprint("documents", __name__, url_prefix="/api/documents")


def _err(msg, code):
    return jsonify(error=msg), code


def _blob_path(doc_id):
    assert valid_doc_id(doc_id)                       # path built ONLY from a validated UUID
    return os.path.join(current_app.config["STORAGE_DIR"], doc_id + ".enc")


def _clean_name(raw):
    name = os.path.basename((raw or "").replace("\\", "/"))
    name = re.sub(r"[\x00-\x1f\x7f]", "", name).strip()[:255]
    return name or "unnamed"


def _enc_name(dek, doc_id, name):
    return base64.b64encode(crypto.aead_encrypt(dek, name.encode(), (doc_id + "|name").encode())).decode()


def _dec_name(dek, doc_id, stored):
    return crypto.aead_decrypt(dek, base64.b64decode(stored), (doc_id + "|name").encode()).decode()


def _denied(db, action, doc_id):
    log_event(db, g.user_id, action, str(doc_id)[:64], "denied")
    return _err("Document not found", 404)            # identical to "no such document"


@bp.post("")
@login_required
def upload():
    f = request.files.get("file")
    if not f:
        return _err("No file provided", 400)
    data = f.read()
    if not data:
        return _err("Empty file", 400)
    db = get_db()
    doc_id, dek = str(uuid.uuid4()), crypto.new_key()
    name = _clean_name(f.filename)
    pub = db.execute("SELECT public_key FROM users WHERE id=?", (g.user_id,)).fetchone()["public_key"]

    blob = crypto.aead_encrypt(dek, data, doc_id.encode())          # bound to this document id
    path, tmp = _blob_path(doc_id), _blob_path(doc_id) + ".part"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as out:
        out.write(blob)
    os.replace(tmp, path)                                           # atomic
    try:
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        db.execute("INSERT INTO documents (id, owner_id, display_name, size_bytes, ciphertext_sha256, created_at)"
                   " VALUES (?,?,?,?,?,?)",
                   (doc_id, g.user_id, _enc_name(dek, doc_id, name), len(data), crypto.sha256_hex(blob), now))
        db.execute("INSERT INTO document_access (document_id, user_id, permission, wrapped_dek, granted_by)"
                   " VALUES (?,?,?,?,?)", (doc_id, g.user_id, "owner", crypto.wrap_key(pub, dek), g.user_id))
        db.commit()
    except Exception:
        db.rollback()
        os.remove(path)                                             # no orphan blobs
        raise
    log_event(db, g.user_id, "upload", doc_id, detail={"size": len(data)})
    return jsonify(id=doc_id, name=name, size=len(data)), 201


@bp.get("")
@login_required
def list_docs():
    """Lists only documents this user holds an unexpired grant for."""
    import time
    db, out = get_db(), []
    rows = db.execute(
        "SELECT d.*, a.permission, a.wrapped_dek, u.username AS owner FROM documents d "
        "JOIN document_access a ON a.document_id=d.id JOIN users u ON u.id=d.owner_id "
        "WHERE a.user_id=? AND (a.expires_at IS NULL OR a.expires_at > ?) ORDER BY d.created_at DESC",
        (g.user_id, time.time())).fetchall()
    for r in rows:
        try:
            dek = crypto.unwrap_key(g.private_key, r["wrapped_dek"])
            name = _dec_name(dek, r["id"], r["display_name"])
        except crypto.CryptoError:
            name = "[unreadable]"
        out.append(dict(id=r["id"], name=name, size=r["size_bytes"], permission=r["permission"],
                        owner=r["owner"], created_at=r["created_at"]))
    return jsonify(out)


def _load_plain(db, doc, doc_id):
    """Integrity-checked read. Returns (plaintext, name) or raises CryptoError/FileNotFoundError."""
    with open(_blob_path(doc_id), "rb") as fh:
        blob = fh.read()
    if crypto.sha256_hex(blob) != doc["ciphertext_sha256"]:         # check 1: stored fingerprint
        raise crypto.CryptoError("hash mismatch")
    dek = crypto.unwrap_key(g.private_key, doc["wrapped_dek"])
    plain = crypto.aead_decrypt(dek, blob, doc_id.encode())         # check 2: GCM tag + doc-id binding
    return plain, _dec_name(dek, doc_id, doc["display_name"])


def _integrity_fail(db, action, doc_id):
    log_event(db, g.user_id, "integrity_failure", doc_id, "failure", {"reason": action})
    return _err("Document failed integrity verification; it may have been modified or damaged", 409)


@bp.get("/<doc_id>")
@login_required
def download(doc_id):
    db = get_db()
    doc = get_grant(db, doc_id, g.user_id, "viewer")
    if not doc:
        return _denied(db, "access_denied", doc_id)
    doc_id = doc_id.lower()
    try:
        plain, name = _load_plain(db, doc, doc_id)
    except (crypto.CryptoError, FileNotFoundError):
        return _integrity_fail(db, "download", doc_id)
    log_event(db, g.user_id, "download", doc_id)
    ascii_name = re.sub(r"[^A-Za-z0-9._-]", "_", name) or "download"
    return Response(plain, mimetype="application/octet-stream", headers={
        "Content-Disposition": f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(name)}"})


@bp.get("/<doc_id>/verify")
@login_required
def verify(doc_id):
    """Checks a document's integrity without returning its contents."""
    db = get_db()
    doc = get_grant(db, doc_id, g.user_id, "viewer")
    if not doc:
        return _denied(db, "access_denied", doc_id)
    doc_id = doc_id.lower()
    try:
        _load_plain(db, doc, doc_id)
    except (crypto.CryptoError, FileNotFoundError):
        return _integrity_fail(db, "verify", doc_id)
    log_event(db, g.user_id, "verify", doc_id)
    return jsonify(integrity="ok")


def _authorize(db, doc_id, need):
    """Returns (doc, None) or (None, error_response). 404 = no grant at all (indistinguishable from
    'does not exist'); 403 = has a grant but not a high enough permission (privilege misuse)."""
    doc = get_grant(db, doc_id, g.user_id, "viewer")
    if not doc:
        return None, _denied(db, "access_denied", doc_id)
    if LEVEL[doc["permission"]] < LEVEL[need]:
        log_event(db, g.user_id, "privilege_denied", doc["id"], "denied", {"permission": doc["permission"]})
        return None, _err("Forbidden: your permission on this document does not allow that", 403)
    return doc, None


def _stage_blob(doc_id, blob):
    tmp = _blob_path(doc_id) + ".part"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as out:
        out.write(blob)
    return tmp


@bp.put("/<doc_id>")
@login_required
def update(doc_id):
    """Editors and owners may replace the content. Same DEK, fresh random nonce. (Last write wins.)"""
    db = get_db()
    doc, err = _authorize(db, doc_id, "editor")
    if err:
        return err
    doc_id = doc_id.lower()
    f = request.files.get("file")
    data = f.read() if f else b""
    if not data:
        return _err("No file provided", 400)
    dek = crypto.unwrap_key(g.private_key, doc["wrapped_dek"])
    blob = crypto.aead_encrypt(dek, data, doc_id.encode())
    tmp = _stage_blob(doc_id, blob)
    try:
        db.execute("UPDATE documents SET size_bytes=?, ciphertext_sha256=? WHERE id=?",
                   (len(data), crypto.sha256_hex(blob), doc_id))
        os.replace(tmp, _blob_path(doc_id))
        db.commit()
    except Exception:
        db.rollback()
        if os.path.exists(tmp):
            os.remove(tmp)
        raise
    log_event(db, g.user_id, "update", doc_id, detail={"size": len(data)})
    return jsonify(id=doc_id, size=len(data))


@bp.delete("/<doc_id>")
@login_required
def delete(doc_id):
    """Owner only. Removes the blob AND every wrapped key (cryptographic erasure): even a
    leftover copy of the blob from a backup becomes permanently undecryptable."""
    db = get_db()
    doc, err = _authorize(db, doc_id, "owner")
    if err:
        return err
    doc_id = doc_id.lower()
    _purge(db, doc_id)
    log_event(db, g.user_id, "delete", doc_id)
    return jsonify(ok=True)


def _purge(db, doc_id):
    db.execute("DELETE FROM document_access WHERE document_id=?", (doc_id,))
    db.execute("DELETE FROM documents WHERE id=?", (doc_id,))
    db.commit()
    try:
        os.remove(_blob_path(doc_id))
    except FileNotFoundError:
        pass


# ---------------- sharing ----------------
MAX_EXPIRY = 30 * 24 * 3600


@bp.post("/<doc_id>/share")
@login_required
def share(doc_id):
    """Owner shares with another user as viewer/editor, optionally time-limited.
    The server unwraps the DEK with the owner's (session-held) private key and re-wraps it
    for the recipient's public key. No bearer links exist: a URL alone grants nothing; the
    recipient must be logged in AND hold a grant."""
    import time
    db = get_db()
    doc, err = _authorize(db, doc_id, "owner")
    if err:
        return err
    data = request.get_json(silent=True) or {}
    perm, uname, exp = data.get("permission"), data.get("username"), data.get("expires_in_seconds")
    if perm not in ("viewer", "editor"):
        return _err("permission must be 'viewer' or 'editor'", 400)
    expires_at = None
    if exp is not None:
        if not isinstance(exp, int) or isinstance(exp, bool) or not (60 <= exp <= MAX_EXPIRY):
            return _err("expires_in_seconds must be an integer between 60 and 2592000", 400)
        expires_at = time.time() + exp
    target = db.execute("SELECT id, public_key FROM users WHERE username=?", (uname if isinstance(uname, str) else "",)).fetchone()
    if not target:
        return _err("User not found", 404)
    if target["id"] == g.user_id:
        return _err("You already own this document", 400)
    dek = crypto.unwrap_key(g.private_key, doc["wrapped_dek"])
    db.execute("INSERT OR REPLACE INTO document_access (document_id, user_id, permission, wrapped_dek, expires_at, granted_by)"
               " VALUES (?,?,?,?,?,?)",
               (doc["id"], target["id"], perm, crypto.wrap_key(target["public_key"], dek), expires_at, g.user_id))
    db.commit()
    log_event(db, g.user_id, "share", doc["id"], detail={"target_user": uname, "permission": perm})
    return jsonify(ok=True, username=uname, permission=perm, expires_at=expires_at)


@bp.get("/<doc_id>/shares")
@login_required
def list_shares(doc_id):
    db = get_db()
    doc, err = _authorize(db, doc_id, "owner")
    if err:
        return err
    rows = db.execute("SELECT u.username, a.permission, a.expires_at FROM document_access a "
                      "JOIN users u ON u.id=a.user_id WHERE a.document_id=? AND a.user_id != ?",
                      (doc["id"], g.user_id)).fetchall()
    return jsonify([dict(r) for r in rows])


@bp.delete("/<doc_id>/share/<username>")
@login_required
def revoke(doc_id, username):
    """Revocation = delete the user's grant AND rotate the document key.
    New random DEK -> content + name re-encrypted -> re-wrapped for the remaining users.
    So the revoked user's old wrapped key no longer opens the stored blob."""
    db = get_db()
    doc, err = _authorize(db, doc_id, "owner")
    if err:
        return err
    doc_id = doc["id"]
    target = db.execute("SELECT u.id FROM users u JOIN document_access a ON a.user_id=u.id "
                        "WHERE u.username=? AND a.document_id=? AND u.id != ?",
                        (username, doc_id, g.user_id)).fetchone()
    if not target:
        return _err("That user has no access to revoke", 404)
    try:
        plain, name = _load_plain(db, doc, doc_id)            # integrity-checked before re-encrypting
    except (crypto.CryptoError, FileNotFoundError):
        return _integrity_fail(db, "revoke", doc_id)
    new_dek = crypto.new_key()
    blob = crypto.aead_encrypt(new_dek, plain, doc_id.encode())
    remaining = db.execute("SELECT a.user_id, u.public_key FROM document_access a JOIN users u ON u.id=a.user_id "
                           "WHERE a.document_id=? AND a.user_id != ?", (doc_id, target["id"])).fetchall()
    tmp = _stage_blob(doc_id, blob)
    try:
        db.execute("DELETE FROM document_access WHERE document_id=? AND user_id=?", (doc_id, target["id"]))
        for r in remaining:
            db.execute("UPDATE document_access SET wrapped_dek=? WHERE document_id=? AND user_id=?",
                       (crypto.wrap_key(r["public_key"], new_dek), doc_id, r["user_id"]))
        db.execute("UPDATE documents SET ciphertext_sha256=?, display_name=? WHERE id=?",
                   (crypto.sha256_hex(blob), _enc_name(new_dek, doc_id, name), doc_id))
        os.replace(tmp, _blob_path(doc_id))
        db.commit()
    except Exception:
        db.rollback()
        if os.path.exists(tmp):
            os.remove(tmp)
        raise
    log_event(db, g.user_id, "revoke", doc_id, detail={"target_user": username})
    return jsonify(ok=True, key_rotated=True)
