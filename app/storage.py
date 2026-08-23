import json
import os
import sqlite3
import time

from . import blake3_scratch

DB_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "app.db")
FILES_DIR = os.path.join(os.path.dirname(__file__), "..", "data", "files")

os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
os.makedirs(FILES_DIR, exist_ok=True)


def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_conn()
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            public_key TEXT NOT NULL,
            private_key TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender TEXT NOT NULL,
            receiver TEXT NOT NULL,
            filename TEXT NOT NULL,
            filepath TEXT NOT NULL,
            chunk_size INTEGER NOT NULL,
            chunk_count INTEGER NOT NULL,
            file_size INTEGER NOT NULL,
            leaves_json TEXT NOT NULL,
            root_hash TEXT NOT NULL,
            signature TEXT NOT NULL,
            prev_record_hash TEXT NOT NULL,
            record_hash TEXT NOT NULL,
            timestamp REAL NOT NULL
        );
        """
    )
    conn.commit()
    conn.close()


# Users
def seed_user(username: str, priv_hex: str, pub_hex: str):
    conn = get_conn()
    conn.execute(
        "INSERT OR IGNORE INTO users (username, public_key, private_key) VALUES (?, ?, ?)",
        (username, pub_hex, priv_hex),
    )
    conn.commit()
    conn.close()


def get_user(username: str):
    conn = get_conn()
    row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    conn.close()
    return row


def list_users():
    conn = get_conn()
    rows = conn.execute("SELECT username, public_key FROM users").fetchall()
    conn.close()
    return rows


# Messages
def _record_hash(sender, receiver, filename, root_hash, signature_hex, prev_record_hash, timestamp):
    # Hash that binds all of a record's fields together, chained to the previous record.
    payload = json.dumps(
        {
            "sender": sender,
            "receiver": receiver,
            "filename": filename,
            "root_hash": root_hash,
            "signature": signature_hex,
            "prev_record_hash": prev_record_hash,
            "timestamp": timestamp,
        },
        sort_keys=True,
    ).encode()
    return blake3_scratch.blake3_hex(payload)


def _last_record_hash():
    conn = get_conn()
    row = conn.execute(
        "SELECT record_hash FROM messages ORDER BY id DESC LIMIT 1"
    ).fetchone()
    conn.close()
    return row["record_hash"] if row else "0" * 64


def save_message(sender, receiver, filename, filepath, chunk_size, chunk_count,
                  file_size, leaves, root_hash, signature_hex):
    timestamp = time.time()
    prev_record_hash = _last_record_hash()
    record_hash = _record_hash(
        sender, receiver, filename, root_hash, signature_hex, prev_record_hash, timestamp
    )

    conn = get_conn()
    cur = conn.execute(
        """
        INSERT INTO messages
        (sender, receiver, filename, filepath, chunk_size, chunk_count, file_size,
         leaves_json, root_hash, signature, prev_record_hash, record_hash, timestamp)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            sender, receiver, filename, filepath, chunk_size, chunk_count, file_size,
            json.dumps(leaves), root_hash, signature_hex, prev_record_hash, record_hash,
            timestamp,
        ),
    )
    conn.commit()
    msg_id = cur.lastrowid
    conn.close()
    return msg_id


def get_message(msg_id: int):
    conn = get_conn()
    row = conn.execute("SELECT * FROM messages WHERE id = ?", (msg_id,)).fetchone()
    conn.close()
    return row


def inbox_for(username: str):
    conn = get_conn()
    rows = conn.execute(
        "SELECT * FROM messages WHERE receiver = ? ORDER BY id DESC", (username,)
    ).fetchall()
    conn.close()
    return rows


def sent_by(username: str):
    conn = get_conn()
    rows = conn.execute(
        "SELECT * FROM messages WHERE sender = ? ORDER BY id DESC", (username,)
    ).fetchall()
    conn.close()
    return rows


def all_messages():
    conn = get_conn()
    rows = conn.execute("SELECT * FROM messages ORDER BY id ASC").fetchall()
    conn.close()
    return rows


def verify_chain():
    # Walk every message in insertion order and confirm each record's prev_record_hash matches the actual record_hash of the message before it.
    rows = all_messages()
    results = []
    expected_prev = "0" * 64
    broken_from = None

    for row in rows:
        recomputed = _record_hash(
            row["sender"], row["receiver"], row["filename"], row["root_hash"],
            row["signature"], row["prev_record_hash"], row["timestamp"],
        )
        prev_ok = row["prev_record_hash"] == expected_prev
        self_ok = recomputed == row["record_hash"]
        ok = prev_ok and self_ok

        if not ok and broken_from is None:
            broken_from = row["id"]

        results.append(
            {
                "id": row["id"],
                "sender": row["sender"],
                "receiver": row["receiver"],
                "filename": row["filename"],
                "prev_ok": prev_ok,
                "self_ok": self_ok,
                "ok": ok,
            }
        )
        expected_prev = row["record_hash"]

    return {
        "chain_intact": broken_from is None,
        "broken_from_id": broken_from,
        "records": results,
    }


# Demo
def demo_corrupt_root(msg_id: int):
    # Mutate a stored message's root_hash.
    conn = get_conn()
    row = conn.execute("SELECT root_hash FROM messages WHERE id = ?", (msg_id,)).fetchone()
    if not row:
        conn.close()
        return False
    corrupted = ("f" if row["root_hash"][0] != "f" else "0") + row["root_hash"][1:]
    conn.execute("UPDATE messages SET root_hash = ? WHERE id = ?", (corrupted, msg_id))
    conn.commit()
    conn.close()
    return True