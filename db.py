"""db.py — basis data SQLite SecureShare."""
import sqlite3
from pathlib import Path

from flask import current_app, g

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT UNIQUE NOT NULL,
    full_name       TEXT NOT NULL,
    role            TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user','admin')),
    password_hash   BLOB NOT NULL,
    public_key_pem  BLOB,
    enc_private_key BLOB,
    kdf_salt        BLOB,
    key_nonce       BLOB,
    is_active       INTEGER NOT NULL DEFAULT 1,
    created_at      TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);
CREATE TABLE IF NOT EXISTS files (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    sender_id     INTEGER NOT NULL REFERENCES users(id),
    recipient_id  INTEGER NOT NULL REFERENCES users(id),
    filename      TEXT NOT NULL,
    size          INTEGER NOT NULL,
    ciphertext    BLOB NOT NULL,
    wrapped_key   BLOB NOT NULL,
    nonce         BLOB NOT NULL,
    signature     BLOB NOT NULL,
    note          TEXT,
    opened_at     TEXT,
    created_at    TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);
CREATE TABLE IF NOT EXISTS logs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER REFERENCES users(id),
    username    TEXT,
    action      TEXT NOT NULL,
    detail      TEXT,
    result      TEXT NOT NULL,
    ip_address  TEXT,
    created_at  TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);
"""


def db_path() -> Path:
    return Path(current_app.instance_path) / "secureshare.db"


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        db_path().parent.mkdir(parents=True, exist_ok=True)
        g.db = sqlite3.connect(db_path())
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    get_db().executescript(SCHEMA)
    get_db().commit()
