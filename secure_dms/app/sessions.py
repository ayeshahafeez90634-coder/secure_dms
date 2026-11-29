"""Server-side session store.

The browser cookie holds only a random opaque token. The unlocked RSA private key
(needed to unwrap document keys) lives only in server memory for the life of the
session -- never on disk, never in the cookie -- and is dropped on logout / idle timeout.
"""
import secrets, time, threading


class SessionStore:
    def __init__(self):
        self._s, self._lock = {}, threading.Lock()

    def create(self, user_id, role, private_key) -> str:
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._s[token] = {"user_id": user_id, "role": role, "key": private_key, "last": time.time()}
        return token

    def get(self, token, idle_seconds):
        with self._lock:
            s = self._s.get(token)
            if not s:
                return None
            if time.time() - s["last"] > idle_seconds:
                del self._s[token]
                return None
            s["last"] = time.time()
            return s

    def destroy(self, token):
        with self._lock:
            self._s.pop(token, None)

    def destroy_user(self, user_id):
        with self._lock:
            for t in [t for t, s in self._s.items() if s["user_id"] == user_id]:
                del self._s[t]


STORE = SessionStore()
