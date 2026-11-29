#!/usr/bin/env python3
"""Creates DEMO accounts and sample documents in the real database (instance/) so the
application can be shown quickly. Safe to run more than once. Demo passwords are public
(see test_data/TEST_DATA_README.md) -- never use this on a real deployment.

    python seed_demo.py
"""
import os, sys

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
from app import create_app
from app.auth import create_user
from app.db import get_db
from security_demo import Browser, PW

DATA = os.path.join(ROOT, "test_data")
FILES = ["sample_confidential_memo.txt", "sample_public_notice.txt", "sample_budget.csv"]


def seed(app, say=print):
    people = {}
    for name in ("alice", "bob", "carol"):
        b = Browser(app)
        if b.signup(name).status_code != 200:
            say(f"! could not log in as {name} (account exists with a different password?)")
            continue
        people[name] = b
    alice = people.get("alice")
    if alice and not alice.get("/api/documents").get_json():
        ids = {}
        for fn in FILES:
            with open(os.path.join(DATA, fn), "rb") as fh:
                r = alice.upload(fh.read(), fn)
            ids[fn] = r.get_json()["id"]
        if "bob" in people:
            alice.share(ids["sample_confidential_memo.txt"], "bob", "viewer")
        if "carol" in people:
            alice.share(ids["sample_budget.csv"], "carol", "editor")
        say("Uploaded 3 sample documents as alice; memo shared with bob (viewer), budget with carol (editor).")
    else:
        say("alice already has documents - skipping sample uploads.")
    with app.app_context():
        db = get_db()
        if not db.execute("SELECT 1 FROM users WHERE username='demoadmin'").fetchone():
            create_user(db, "demoadmin", PW, role="admin")
            say("Created admin 'demoadmin'.")
    return people


if __name__ == "__main__":
    app = create_app()
    seed(app)
    print("\nDemo logins (local demo only):  alice / bob / carol / demoadmin   password: " + PW)
