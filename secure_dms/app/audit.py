"""Tamper-evident audit log.

Each entry stores prev_hash and entry_hash = HMAC(audit_key, prev_hash || canonical_json(entry)).
 * Editing or deleting a middle record breaks every later hash  -> detected by verify_chain().
 * The HMAC key is kept outside the DB, so someone with only DB access cannot forge a valid chain.
 * SQL triggers (see db.py) additionally block UPDATE/DELETE through the normal connection.
Never log passwords, keys, tokens or document contents: `detail` is restricted to a safe allow-list.
"""
import json
from datetime import datetime, timezone
from flask import current_app, request
from .crypto import hmac_hex

GENESIS = "0" * 64
SAFE_DETAIL_KEYS = {"permission", "reason", "role", "username", "permission", "doc_name", "size", "target_user"}


def _canonical(ts, actor_id, action, target, outcome, ip, detail):
    return json.dumps([ts, actor_id, action, target, outcome, ip, detail],
                      separators=(",", ":"), sort_keys=True)


def log_event(db, actor_id, action, target=None, outcome="success", detail=None):
    detail = {k: v for k, v in (detail or {}).items() if k in SAFE_DETAIL_KEYS}
    detail_s = json.dumps(detail, sort_keys=True) if detail else None
    ip = request.remote_addr if request else None
    ts = datetime.now(timezone.utc).isoformat(timespec="seconds")
    db.execute("BEGIN IMMEDIATE") if not db.in_transaction else None
    row = db.execute("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    prev = row["entry_hash"] if row else GENESIS
    h = hmac_hex(current_app.config["AUDIT_KEY"],
                 (prev + _canonical(ts, actor_id, action, target, outcome, ip, detail_s)).encode())
    db.execute("INSERT INTO audit_log (ts,actor_id,action,target,outcome,ip,detail,prev_hash,entry_hash)"
               " VALUES (?,?,?,?,?,?,?,?,?)",
               (ts, actor_id, action, target, outcome, ip, detail_s, prev, h))
    db.commit()


def verify_chain(db):
    """Returns (ok, first_bad_id). Detects edits and middle deletions.
    Limitation: removing the newest entries is only detectable against an external anchor."""
    prev = GENESIS
    for r in db.execute("SELECT * FROM audit_log ORDER BY id"):
        expect = hmac_hex(current_app.config["AUDIT_KEY"],
                          (prev + _canonical(r["ts"], r["actor_id"], r["action"], r["target"],
                                             r["outcome"], r["ip"], r["detail"])).encode())
        if r["prev_hash"] != prev or r["entry_hash"] != expect:
            return False, r["id"]
        prev = r["entry_hash"]
    return True, None


def get_anchor(db):
    """'<id>:<entry_hash>' of the newest entry. Store it OUTSIDE the server (printed log, email, WORM
    storage). Later, check_anchor() proves nothing up to that point was removed or rewritten --
    this closes the tail-truncation gap that the hash chain alone cannot detect."""
    r = db.execute("SELECT id, entry_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    return f"{r['id']}:{r['entry_hash']}" if r else None


def check_anchor(db, anchor):
    try:
        n, h = anchor.split(":")
        r = db.execute("SELECT entry_hash FROM audit_log WHERE id=?", (int(n),)).fetchone()
    except (ValueError, AttributeError):
        return False
    return bool(r) and r["entry_hash"] == h
