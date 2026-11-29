import sqlite3
from flask import g, current_app

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT NOT NULL UNIQUE COLLATE NOCASE,
    role            TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user','admin')),
    pw_hash         TEXT NOT NULL,          -- Argon2id verifier (own salt)
    kdf_salt        BLOB NOT NULL,          -- separate salt for the key-encryption key
    public_key      BLOB NOT NULL,          -- RSA-3072 public key (DER)
    enc_private_key BLOB NOT NULL,          -- private key, AES-GCM encrypted under password-derived KEK
    failed_logins   INTEGER NOT NULL DEFAULT 0,
    locked_until    REAL NOT NULL DEFAULT 0,
    created_at      TEXT NOT NULL
);

-- Documents: metadata only. File bytes live encrypted in STORAGE_DIR (Step 2).
CREATE TABLE IF NOT EXISTS documents (
    id            TEXT PRIMARY KEY,         -- random UUID, not a sequential integer
    owner_id      INTEGER NOT NULL REFERENCES users(id),
    display_name  TEXT NOT NULL,
    size_bytes    INTEGER NOT NULL,
    ciphertext_sha256 TEXT NOT NULL,        -- integrity check of the stored blob
    created_at    TEXT NOT NULL
);

-- One row per (document, user) = access grant + that user's wrapped copy of the DEK.
CREATE TABLE IF NOT EXISTS document_access (
    document_id TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    user_id     INTEGER NOT NULL REFERENCES users(id),
    permission  TEXT NOT NULL CHECK (permission IN ('owner','editor','viewer')),
    wrapped_dek BLOB NOT NULL,              -- DEK encrypted with that user's RSA public key
    expires_at  REAL,                       -- optional permission expiry
    granted_by  INTEGER NOT NULL REFERENCES users(id),
    PRIMARY KEY (document_id, user_id)
);

-- Tamper-evident audit trail: each row is HMAC-chained to the previous one.
CREATE TABLE IF NOT EXISTS audit_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         TEXT NOT NULL,
    actor_id   INTEGER,
    action     TEXT NOT NULL,
    target     TEXT,
    outcome    TEXT NOT NULL,
    ip         TEXT,
    detail     TEXT,
    prev_hash  TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
"""


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"], timeout=10)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def close_db(_=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    get_db().executescript(SCHEMA)
