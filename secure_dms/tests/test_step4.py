import io, re, os
import pytest
from app import create_app
from app.db import get_db
from tests.test_step1 import PW

STATIC = os.path.join(os.path.dirname(__file__), "..", "app", "static")


@pytest.fixture()
def sapp(tmp_path):
    from app.sessions import STORE
    STORE._s.clear()
    return create_app({"DATABASE": str(tmp_path / "s.sqlite3"), "STORAGE_DIR": str(tmp_path / "b"), "TESTING": True,
                       "CSRF_ENABLED": True, "RATELIMIT_ENABLED": True, "RATE_AUTH_LIMIT": 4, "RATE_API_LIMIT": 1000})


class C:
    """Test browser: fetches a CSRF token like the UI does and attaches it to unsafe requests."""
    def __init__(self, app):
        self.c = app.test_client()
        self.t = self.c.get("/api/auth/csrf").get_json()["csrf"]

    def req(self, m, url, **kw):
        h = kw.pop("headers", {}); h.setdefault("X-CSRF-Token", self.t)
        r = getattr(self.c, m)(url, headers=h, **kw)
        if url.endswith("/login") and r.status_code == 200:
            self.t = r.get_json()["csrf"]
        return r

    def post(self, u, **kw): return self.req("post", u, **kw)
    def get(self, u, **kw): return self.req("get", u, **kw)
    def put(self, u, **kw): return self.req("put", u, **kw)
    def delete(self, u, **kw): return self.req("delete", u, **kw)


def test_csrf_required_on_unsafe_requests(sapp):
    c = sapp.test_client()
    body = {"username": "alice", "password": PW}
    assert c.post("/api/auth/register", json=body).status_code == 403          # no token
    tok = c.get("/api/auth/csrf").get_json()["csrf"]
    assert c.post("/api/auth/register", json=body, headers={"X-CSRF-Token": "forged"}).status_code == 403
    assert c.post("/api/auth/register", json=body, headers={"X-CSRF-Token": tok}).status_code == 201
    assert c.get("/healthz").status_code == 200                                # GET needs no token


def test_cross_site_origin_rejected_even_with_valid_token(sapp):
    c = sapp.test_client(); tok = c.get("/api/auth/csrf").get_json()["csrf"]
    r = c.post("/api/auth/register", json={"username": "eve", "password": PW},
               headers={"X-CSRF-Token": tok, "Origin": "https://evil.example"})
    assert r.status_code == 403
    with sapp.app_context():
        assert get_db().execute("SELECT COUNT(*) c FROM audit_log WHERE action='csrf_failure'").fetchone()["c"] == 1


def test_token_rotates_on_login_and_all_actions_need_it(sapp):
    b = C(sapp); b.post("/api/auth/register", json={"username": "alice", "password": PW})
    old = b.t
    assert b.post("/api/auth/login", json={"username": "alice", "password": PW}).status_code == 200
    assert b.t != old
    # forged cross-site upload / delete / share without a token must fail
    anon = {"X-CSRF-Token": "x"}
    r = b.c.post("/api/documents", data={"file": (io.BytesIO(b"a"), "a.txt")}, content_type="multipart/form-data", headers=anon)
    assert r.status_code == 403
    r = b.post("/api/documents", data={"file": (io.BytesIO(b"a"), "a.txt")}, content_type="multipart/form-data")
    assert r.status_code == 201
    did = r.get_json()["id"]
    assert b.c.delete(f"/api/documents/{did}", headers=anon).status_code == 403
    assert b.c.post("/api/auth/logout", headers=anon).status_code == 403
    assert b.get(f"/api/documents/{did}").status_code == 200                   # document survived
    assert b.delete(f"/api/documents/{did}").status_code == 200


def test_rate_limit_on_login(sapp):
    b = C(sapp)
    codes = [b.post("/api/auth/login", json={"username": "ghost", "password": "wrong-password-1"}).status_code for _ in range(6)]
    assert codes[:4] == [401] * 4 and codes[4:] == [429, 429]
    r = b.post("/api/auth/login", json={"username": "ghost", "password": "x"})
    assert r.status_code == 429 and int(r.headers["Retry-After"]) >= 1
    with sapp.app_context():
        assert get_db().execute("SELECT COUNT(*) c FROM audit_log WHERE action='rate_limited'").fetchone()["c"] >= 1


def test_security_headers_and_ui_served(sapp):
    r = sapp.test_client().get("/")
    assert r.status_code == 200 and b"Secure Document Vault" in r.data
    h = r.headers
    csp = h["Content-Security-Policy"]
    assert "script-src 'self'" in csp and "frame-ancestors 'none'" in csp and "object-src 'none'" in csp
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp
    assert h["X-Content-Type-Options"] == "nosniff" and h["X-Frame-Options"] == "DENY"
    assert h["Referrer-Policy"] == "no-referrer" and h["Cache-Control"] == "no-store"
    assert sapp.test_client().get("/static/app.js").status_code == 200
    assert sapp.test_client().get("/static/style.css").status_code == 200


def test_ui_has_no_inline_script_or_dom_xss_sinks():
    html = open(os.path.join(STATIC, "index.html"), encoding="utf-8").read()
    js = open(os.path.join(STATIC, "app.js"), encoding="utf-8").read()
    assert not re.search(r"<script(?![^>]*\bsrc=)", html)                     # no inline scripts
    assert not re.search(r"\son[a-z]+\s*=", html, re.I)                       # no inline handlers
    assert "style=" not in html
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        assert sink not in js, sink


def test_malicious_filename_is_stored_and_returned_as_data(sapp):
    b = C(sapp); b.post("/api/auth/register", json={"username": "alice", "password": PW})
    b.post("/api/auth/login", json={"username": "alice", "password": PW})
    evil = '<img src=x onerror=alert(1)>.txt'
    r = b.post("/api/documents", data={"file": (io.BytesIO(b"hi"), evil)}, content_type="multipart/form-data")
    assert r.status_code == 201
    lst = b.get("/api/documents")
    assert lst.mimetype == "application/json" and lst.get_json()[0]["name"] == evil   # JSON data, rendered via textContent
    d = b.get(f"/api/documents/{r.get_json()['id']}")
    assert d.mimetype == "application/octet-stream" and "attachment" in d.headers["Content-Disposition"]


def test_full_flow_with_csrf(sapp):
    a, bob = C(sapp), C(sapp)
    for c, u in ((a, "alice"), (bob, "bob")):
        c.post("/api/auth/register", json={"username": u, "password": PW}); c.post("/api/auth/login", json={"username": u, "password": PW})
    did = a.post("/api/documents", data={"file": (io.BytesIO(b"secret"), "s.txt")}, content_type="multipart/form-data").get_json()["id"]
    assert a.post(f"/api/documents/{did}/share", json={"username": "bob", "permission": "viewer"}).status_code == 200
    assert bob.get(f"/api/documents/{did}").data == b"secret"
    assert a.delete(f"/api/documents/{did}/share/bob").status_code == 200
    assert bob.get(f"/api/documents/{did}").status_code == 404
