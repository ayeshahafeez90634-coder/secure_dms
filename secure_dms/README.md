# Secure Document Vault - CS3002 Information Security Semester Project

A secure document management system: documents are encrypted before they reach disk, access is enforced
on the server for every request, sharing can be time-limited and revoked (with key rotation), integrity is
verifiable, and every security-relevant action goes into a tamper-evident audit trail.

**Stack:** Python 3.10+ (tested on 3.12 and 3.14), Flask, SQLite, `cryptography`, `argon2-cffi`. No cryptography is implemented by hand.

## 1. Setup

### Windows (PowerShell)
Run these one at a time, inside the project folder (the one containing `run.py`):

```powershell
python -m venv venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass     # only if activation is blocked
.\venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python manage.py create-admin admin                            # asks for a password (12+ characters)
python run.py
```

### Linux / macOS
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python manage.py create-admin admin
python run.py
```

Open <http://127.0.0.1:5000>. Stop the server with `Ctrl+C`.

**Next time** you only need: activate the venv, then `python run.py`. Accounts and documents persist in `instance/`
(do not delete that folder, and never commit it).

## 2. Quick demo data (optional)
In a second terminal (venv activated):
```
python seed_demo.py
```
Creates `alice`, `bob`, `carol` and `demoadmin` (password `Demo-Passw0rd-Strong!`, local demo only), uploads dummy
files from `test_data/`, and shares them (memo -> bob as viewer, budget -> carol as editor).
Use a normal window for one user and a Private/Incognito window for another so their sessions stay separate.

## 3. Tests and security demonstration
```
python -m pytest -q            # 40 automated tests (~1 minute)
python security_demo.py        # 7 required attack scenarios + 2 bonus; writes SECURITY_TEST_REPORT.md
python manage.py verify-audit  # checks the audit-log hash chain
python manage.py audit-anchor  # prints "<id>:<hash>" - keep it OFF the server
python manage.py verify-audit <id>:<hash>   # also proves no entries were removed
```
The demo runs only against this application in a temporary directory, with controlled dummy data.

## 4. Features
| Area | What is implemented |
|---|---|
| Identity | Registration, login, Argon2id password hashing, lockout after repeated failures, password change, server-side sessions (15 min idle timeout) |
| Documents | Upload, list, download, replace, delete, integrity verification |
| Confidentiality | Per-document AES-256-GCM key; keys wrapped per user with RSA-3072-OAEP; private keys encrypted under an Argon2id-derived key; filenames encrypted too |
| Access control | Roles (user/admin) + per-document owner/editor/viewer; checked server-side on every request; admins cannot read contents |
| Sharing | Share with viewer/editor, optional expiry, revocation that rotates the document key; no shareable links |
| Integrity | SHA-256 fingerprint + AES-GCM tag bound to the document id; tampering returns HTTP 409 and is logged |
| Audit | HMAC-chained append-only log, allow-listed fields (no secrets), admin viewer with filters, chain verification, off-server anchor, suspicious-activity triage |
| Hardening | CSRF tokens + Origin check, rate limiting, strict CSP and other headers, UI never parses HTML strings |

## 5. Project layout
```
app/              application (auth, documents, access, admin, audit, crypto, security, sessions, static UI)
tests/            automated tests (one file per development step)
test_data/        dummy documents and demo-account notes (no real secrets)
screenshots/      demonstration screenshots of the web UI and live-run evidence images used in the report
manage.py         admin CLI (create-admin, verify-audit, audit-anchor)
seed_demo.py      optional demo data
security_demo.py  attack demonstrations -> SECURITY_TEST_REPORT.md
run.py            start the development server
```

## 6. API summary
```
POST /api/auth/register | /login | /logout | /change-password      GET /api/auth/me | /csrf
POST   /api/documents                      upload (multipart field "file")
GET    /api/documents                      list documents you can access
GET    /api/documents/<id>                 download (decrypt + integrity check)
GET    /api/documents/<id>/verify          integrity check only
PUT    /api/documents/<id>                 editor/owner: replace content
DELETE /api/documents/<id>                 owner: delete blob and all wrapped keys
POST   /api/documents/<id>/share           owner: {"username","permission","expires_in_seconds"?}
GET    /api/documents/<id>/shares          owner: list grants
DELETE /api/documents/<id>/share/<user>    owner: revoke + rotate document key
GET    /api/admin/users | /documents | /audit | /audit/verify | /suspicious     admin (metadata only)
POST   /api/admin/users/<id>/unlock        DELETE /api/admin/documents/<id>     admin
```
Every POST/PUT/DELETE needs the `X-CSRF-Token` header (the web UI does this automatically).

## 7. Known limitations (see the report for discussion)
- No multi-factor authentication and no password recovery: a forgotten password means that user's documents cannot be decrypted (by design - the server never holds usable keys).
- Encryption is server-side: a fully compromised running server could see plaintext of logged-in users' documents. True end-to-end encryption would need client-side cryptography.
- Metadata is visible to someone who steals the database (document sizes, timestamps, usernames, who shares with whom).
- Rolling a document back to an older valid version while also forging its database fingerprint is not detected.
- Revocation cannot recall copies a user already downloaded.
- Runs over HTTP on localhost. For HTTPS deployments set `DMS_SECURE_COOKIES=1` and put it behind a TLS-terminating proxy.
- Sessions and rate-limit counters live in memory (single process; sessions end when the server restarts).

## 8. Troubleshooting (Windows)
- *"running scripts is disabled"* -> run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`, then activate again.
- *`pip` not recognized* -> use `python -m pip ...`.
- *`&&` not valid* -> PowerShell 5 does not support it; run commands one per line.
- *"No module named flask"* -> the venv is not activated (the prompt should start with `(venv)`).
- Run the server and the tests/demo in **separate** terminals.

## 9. Third-party software and acknowledgements
Flask (BSD-3), cryptography (Apache-2.0/BSD), argon2-cffi (MIT), pytest (MIT). All cryptographic operations use these
libraries; no algorithm is implemented from scratch. Design guidance consulted: OWASP ASVS and Cheat Sheet Series
(Password Storage, Session Management, CSRF Prevention, Logging), NIST SP 800-38D (GCM), RFC 9106 (Argon2), RFC 8017 (RSA-OAEP).
