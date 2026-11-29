"""Administrator endpoints -- least privilege.

Admins can manage accounts, see document METADATA, read the audit trail and verify its integrity.
They CANNOT read document contents or filenames: they hold no wrapped document key and the
document routes give them no special path. Admin reads of the audit log are themselves audited.
"""
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from flask import Blueprint, request, jsonify, g
from .db import get_db
from .auth import role_required
from .audit import log_event, verify_chain
from .access import valid_doc_id
from flask import current_app

bp = Blueprint("admin", __name__, url_prefix="/api/admin")


@bp.get("/users")
@role_required("admin")
def users():
    rows = get_db().execute("SELECT id, username, role, created_at, failed_logins, locked_until FROM users ORDER BY id").fetchall()
    return jsonify([dict(r, locked=r["locked_until"] > time.time()) for r in rows])


@bp.post("/users/<int:uid>/unlock")
@role_required("admin")
def unlock(uid):
    db = get_db()
    db.execute("UPDATE users SET failed_logins=0, locked_until=0 WHERE id=?", (uid,)); db.commit()
    log_event(db, g.user_id, "admin_unlock", str(uid))
    return jsonify(ok=True)


@bp.get("/documents")
@role_required("admin")
def documents():
    """Metadata only: no names (encrypted), no content, no keys."""
    rows = get_db().execute(
        "SELECT d.id, u.username AS owner, d.size_bytes, d.created_at, "
        "(SELECT COUNT(*) FROM document_access a WHERE a.document_id=d.id) AS grants "
        "FROM documents d JOIN users u ON u.id=d.owner_id ORDER BY d.created_at DESC").fetchall()
    return jsonify([dict(r) for r in rows])


@bp.delete("/documents/<doc_id>")
@role_required("admin")
def remove_document(doc_id):
    """Takedown without reading: removes blob + all keys."""
    from .documents import _purge
    db = get_db()
    if not valid_doc_id(doc_id) or not db.execute("SELECT 1 FROM documents WHERE id=?", (doc_id.lower(),)).fetchone():
        return jsonify(error="Document not found"), 404
    _purge(db, doc_id.lower())
    log_event(db, g.user_id, "admin_delete_document", doc_id.lower())
    return jsonify(ok=True)


@bp.get("/audit")
@role_required("admin")
def audit():
    q, args = "SELECT id, ts, actor_id, action, target, outcome, ip, detail FROM audit_log WHERE 1=1", []
    for key, col in (("action", "action"), ("actor_id", "actor_id"), ("outcome", "outcome")):
        if request.args.get(key):
            q += f" AND {col}=?"; args.append(request.args[key])
    try:
        limit = max(1, min(int(request.args.get("limit", 100)), 500))
    except ValueError:
        limit = 100
    db = get_db()
    rows = db.execute(q + " ORDER BY id DESC LIMIT ?", args + [limit]).fetchall()
    ok, bad = verify_chain(db)
    log_event(db, g.user_id, "admin_view_audit")
    return jsonify(chain_ok=ok, first_bad_id=bad, entries=[dict(r) for r in rows])


@bp.get("/audit/verify")
@role_required("admin")
def audit_verify():
    ok, bad = verify_chain(get_db())
    return jsonify(chain_ok=ok, first_bad_id=bad)


DENIAL_ACTIONS = {"access_denied", "delete_denied", "privilege_denied"}
SEVERITY_ORDER = {"high": 0, "medium": 1, "info": 2}


@bp.get("/suspicious")
@role_required("admin")
def suspicious():
    """Rule-based triage of the audit trail: helps an investigator tell routine activity from
    behaviour worth a closer look. Rules are transparent (no black-box scoring) and only use
    metadata that is already in the audit log - never document contents."""
    try:
        hours = max(1, min(int(request.args.get("hours", 24)), 720))
    except ValueError:
        hours = 24
    cfg = current_app.config
    since = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat(timespec="seconds")
    db = get_db()
    rows = db.execute("SELECT id, ts, actor_id, action, target, outcome, ip FROM audit_log WHERE ts >= ? ORDER BY id", (since,)).fetchall()
    names = {r["id"]: r["username"] for r in db.execute("SELECT id, username FROM users")}
    who = lambda aid: "anonymous" if aid is None else names.get(aid, f"user#{aid}")
    findings = []

    def add(sev, rule, subject, items, hint):
        findings.append({"severity": sev, "rule": rule, "subject": subject, "count": len(items),
                         "first_seen": items[0]["ts"], "last_seen": items[-1]["ts"], "hint": hint})

    denied = defaultdict(list)
    bad_login_by_account, bad_login_by_ip = defaultdict(list), defaultdict(list)
    csrf_by_ip, limited_by_ip = defaultdict(list), defaultdict(list)
    for r in rows:
        if r["action"] in DENIAL_ACTIONS and r["actor_id"] is not None:
            denied[r["actor_id"]].append(r)
        elif r["action"] == "login" and r["outcome"] == "failure":
            bad_login_by_account[r["target"]].append(r); bad_login_by_ip[r["ip"]].append(r)
        elif r["action"] == "csrf_failure":
            csrf_by_ip[r["ip"]].append(r)
        elif r["action"] == "rate_limited":
            limited_by_ip[r["ip"]].append(r)
        elif r["action"] == "integrity_failure":
            add("high", "integrity_failure", f"document {str(r['target'])[:8]}...", [r],
                "A stored document failed its integrity check: possible tampering or storage damage. Investigate immediately.")
        elif r["action"] == "admin_delete_document":
            add("info", "admin_takedown", who(r["actor_id"]), [r], "An administrator removed a document (audited for accountability).")

    t = cfg["SUSPICIOUS_DENIED_THRESHOLD"]
    for aid, items in denied.items():
        if len(items) >= t:
            add("high" if len(items) >= 3 * t else "medium", "repeated_denied_access", who(aid), items,
                "Many refused requests from one user: possible probing of other users' documents or identifier guessing.")
    t = cfg["SUSPICIOUS_LOGIN_THRESHOLD"]
    for acct, items in bad_login_by_account.items():
        if len(items) >= t:
            add("high" if len(items) >= 3 * t else "medium", "failed_logins", str(acct), items,
                "Many failed logins against one account: possible password guessing (the account may be locked).")
    for ip, items in bad_login_by_ip.items():
        if len({i["target"] for i in items}) >= 3 and len(items) >= t:
            add("high", "many_accounts_from_one_ip", str(ip), items,
                "One address failing against several accounts: possible password spraying.")
    for ip, items in csrf_by_ip.items():
        if len(items) >= 3:
            add("medium", "csrf_failures", str(ip), items, "Repeated forged or cross-site requests were blocked.")
    for ip, items in limited_by_ip.items():
        add("medium", "rate_limited", str(ip), items, "This address exceeded the login rate limit.")

    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], -f["count"]))
    log_event(db, g.user_id, "admin_view_suspicious")
    return jsonify(window_hours=hours, findings=findings)
