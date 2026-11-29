"""Request hardening: rate limiting, CSRF protection, Origin check.

CSRF: every state-changing /api request (POST/PUT/DELETE) must carry an X-CSRF-Token header equal
to the random token stored in the signed session cookie. A malicious site cannot read that token
(same-origin policy), so a forged cross-site request lacks it. We also reject requests whose
Origin header does not match our host (defence in depth on top of SameSite=Lax cookies).

Rate limiting: sliding window per client IP, stricter on login/register to slow online guessing
(per-account lockout from Step 1 complements it). Behind a reverse proxy, configure ProxyFix so
remote_addr is the real client address.
"""
import hmac, time, threading
from collections import defaultdict, deque
from urllib.parse import urlparse
from flask import request, session, jsonify, current_app
from .db import get_db
from .audit import log_event


class RateLimiter:
    def __init__(self):
        self._hits, self._lock = defaultdict(deque), threading.Lock()

    def hit(self, key, limit, window):
        """Returns 0 if allowed, else seconds to wait."""
        now = time.time()
        with self._lock:
            q = self._hits[key]
            while q and q[0] <= now - window:
                q.popleft()
            if len(q) >= limit:
                return max(1, int(q[0] + window - now))
            q.append(now)
            if len(self._hits) > 10000:                       # bound memory
                for k in [k for k, v in self._hits.items() if not v]:
                    del self._hits[k]
            return 0


def init_security(app):
    app.extensions["limiter"] = RateLimiter()

    @app.before_request
    def guard():
        if not request.path.startswith("/api/"):
            return None
        cfg = current_app.config
        if cfg["RATELIMIT_ENABLED"]:
            auth_bucket = request.path in ("/api/auth/login", "/api/auth/register")
            limit = cfg["RATE_AUTH_LIMIT"] if auth_bucket else cfg["RATE_API_LIMIT"]
            wait = current_app.extensions["limiter"].hit(
                f"{'auth' if auth_bucket else 'api'}:{request.remote_addr}", limit, cfg["RATE_WINDOW"])
            if wait:
                if auth_bucket:
                    log_event(get_db(), None, "rate_limited", request.path, "denied")
                resp = jsonify(error="Too many requests. Please slow down.")
                resp.status_code = 429
                resp.headers["Retry-After"] = str(wait)
                return resp
        if cfg["CSRF_ENABLED"] and request.method not in ("GET", "HEAD", "OPTIONS"):
            origin = request.headers.get("Origin")
            token = request.headers.get("X-CSRF-Token", "")
            expected = session.get("csrf", "")
            bad_origin = origin is not None and urlparse(origin).netloc != request.host
            if bad_origin or not expected or not hmac.compare_digest(token, expected):
                log_event(get_db(), None, "csrf_failure", request.path, "denied",
                          {"reason": "bad_origin" if bad_origin else "bad_token"})
                return jsonify(error="CSRF validation failed"), 403
        return None
