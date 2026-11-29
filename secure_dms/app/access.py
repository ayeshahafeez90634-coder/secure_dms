"""Central, server-side authorization. EVERY document operation goes through get_grant().

A grant exists only if a document_access row exists for (document, user), has not expired,
and its permission level is high enough. Anything else -> None -> the route answers 404
(same response as "does not exist", so IDs cannot be probed). Hiding UI buttons is never relied on.
Admins get no special path here: an admin without a wrapped key cannot decrypt anything anyway.
"""
import time, uuid

LEVEL = {"viewer": 1, "editor": 2, "owner": 3}


def valid_doc_id(doc_id: str) -> bool:
    try:
        return str(uuid.UUID(doc_id)) == doc_id.lower()
    except (ValueError, AttributeError, TypeError):
        return False


def get_grant(db, doc_id: str, user_id: int, need: str = "viewer"):
    if not valid_doc_id(doc_id):
        return None
    row = db.execute(
        "SELECT d.*, a.permission, a.wrapped_dek, a.expires_at FROM documents d "
        "JOIN document_access a ON a.document_id = d.id WHERE d.id = ? AND a.user_id = ?",
        (doc_id.lower(), user_id)).fetchone()
    if not row:
        return None
    if row["expires_at"] is not None and row["expires_at"] < time.time():
        return None
    if LEVEL[row["permission"]] < LEVEL[need]:
        return None
    return row
