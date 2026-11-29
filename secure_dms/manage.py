"""Admin CLI.  Usage:
    python manage.py create-admin <username>      (prompts for password)
    python manage.py verify-audit [anchor]        (checks the audit hash chain; optional anchor "<id>:<hash>")
    python manage.py audit-anchor                 (prints the newest "<id>:<hash>" -- store it off-server)
"""
import sys, getpass
from app import create_app
from app.db import get_db
from app.auth import create_user, validate_credentials
from app.audit import log_event, verify_chain, get_anchor, check_anchor

app = create_app()
with app.app_context():
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "create-admin" and len(sys.argv) == 3:
        pw = getpass.getpass("Password: ")
        problem = validate_credentials(sys.argv[2], pw)
        if problem:
            sys.exit(problem)
        db = get_db()
        uid = create_user(db, sys.argv[2], pw, role="admin")
        log_event(db, uid, "create_admin", sys.argv[2])
        print("Admin created.")
    elif cmd == "verify-audit":
        db = get_db()
        ok, bad = verify_chain(db)
        print("Audit chain OK" if ok else f"TAMPERING DETECTED at audit id {bad}")
        if len(sys.argv) == 3:
            print("Anchor OK (no entries removed)" if check_anchor(db, sys.argv[2])
                  else "ANCHOR MISMATCH: entries were removed or rewritten")
    elif cmd == "audit-anchor":
        print(get_anchor(get_db()) or "audit log is empty")
    else:
        print(__doc__)
