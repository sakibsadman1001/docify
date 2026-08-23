import os
import random
import re
import time

from fastapi import FastAPI, UploadFile, File, Form, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from . import blake3_tree as bt
from . import crypto_utils as cu
from . import storage as db

app = FastAPI(title="Secure Document Integrity & Version Verification System")

STATIC_DIR = os.path.join(os.path.dirname(__file__), "..", "static")
DEMO_DIR = os.path.join(os.path.dirname(__file__), "..", "data", "demo_tampered")
os.makedirs(DEMO_DIR, exist_ok=True)

DEMO_USERS = ["alice", "bob"]

_PDF_TEXT_PATTERN = re.compile(rb"\(([^()\\]{6,80})\)\s*Tj")


def _find_safe_tamper_span(data: bytes):
    # Pick a text-string literal to mutate, roughly in the middle third of the file.
    matches = list(_PDF_TEXT_PATTERN.finditer(data))
    if not matches:
        return None
    lo, hi = len(data) // 3, (len(data) * 2) // 3
    in_range = [m for m in matches if lo <= m.start() <= hi]
    chosen = in_range[len(in_range) // 2] if in_range else matches[len(matches) // 2]
    return chosen.span(1)


@app.on_event("startup")
def startup():
    db.init_db()
    # Seed two demo users with real Ed25519 key pairs, if they don't already exist.
    for username in DEMO_USERS:
        if db.get_user(username) is None:
            priv, pub = cu.generate_keypair()
            db.seed_user(username, priv.hex(), pub.hex())


# Users
@app.get("/api/users")
def api_list_users():
    rows = db.list_users()
    return [{"username": r["username"], "public_key": r["public_key"]} for r in rows]


# Sending
@app.post("/api/send")
async def api_send(sender: str = Form(...), receiver: str = Form(...), file: UploadFile = File(...)):
    if sender == receiver:
        raise HTTPException(400, "Sender and receiver must be different users.")

    sender_row = db.get_user(sender)
    receiver_row = db.get_user(receiver)
    if sender_row is None or receiver_row is None:
        raise HTTPException(404, "Unknown sender or receiver.")

    data = await file.read()
    hashed = bt.hash_document(data)

    # Sign the root hash's raw bytes with the sender's private key.
    priv_bytes = bytes.fromhex(sender_row["private_key"])
    signature = cu.sign(priv_bytes, bytes.fromhex(hashed["root"]))

    safe_name = f"{int(time.time() * 1000)}_{file.filename}"
    filepath = os.path.join(db.FILES_DIR, safe_name)
    with open(filepath, "wb") as f:
        f.write(data)

    msg_id = db.save_message(
        sender=sender,
        receiver=receiver,
        filename=file.filename,
        filepath=filepath,
        chunk_size=hashed["chunk_size"],
        chunk_count=hashed["chunk_count"],
        file_size=hashed["file_size"],
        leaves=hashed["leaves"],
        root_hash=hashed["root"],
        signature_hex=signature.hex(),
    )

    return {
        "id": msg_id,
        "root_hash": hashed["root"],
        "chunk_count": hashed["chunk_count"],
        "file_size": hashed["file_size"],
        "signature": signature.hex(),
    }


# Inbox
def _serialize_message_summary(row):
    return {
        "id": row["id"],
        "sender": row["sender"],
        "receiver": row["receiver"],
        "filename": row["filename"],
        "file_size": row["file_size"],
        "chunk_count": row["chunk_count"],
        "root_hash": row["root_hash"],
        "timestamp": row["timestamp"],
    }


@app.get("/api/inbox/{username}")
def api_inbox(username: str):
    return [_serialize_message_summary(r) for r in db.inbox_for(username)]


@app.get("/api/sent/{username}")
def api_sent(username: str):
    return [_serialize_message_summary(r) for r in db.sent_by(username)]


@app.get("/api/message/{msg_id}")
def api_message(msg_id: int):
    row = db.get_message(msg_id)
    if row is None:
        raise HTTPException(404, "Message not found.")
    return _serialize_message_summary(row)


@app.get("/api/download/original/{msg_id}")
def api_download_original(msg_id: int):
    row = db.get_message(msg_id)
    if row is None:
        raise HTTPException(404, "Message not found.")
    return FileResponse(row["filepath"], filename=row["filename"], media_type="application/pdf")


# Verify
@app.post("/api/verify/{msg_id}")
async def api_verify(msg_id: int, file: UploadFile = File(...)):
    row = db.get_message(msg_id)
    if row is None:
        raise HTTPException(404, "Message not found.")

    sender_row = db.get_user(row["sender"])
    data = await file.read()

    chunk_size = row["chunk_size"]
    new_leaves, _ = bt.leaves_from_bytes(data, chunk_size)
    new_levels = bt.build_tree(new_leaves)
    new_root = bt.root_of(new_levels)

    old_leaves = __import__("json").loads(row["leaves_json"])

    integrity_ok = (new_root == row["root_hash"])

    signature_ok = cu.verify(
        bytes.fromhex(sender_row["public_key"]),
        bytes.fromhex(row["root_hash"]),
        bytes.fromhex(row["signature"]),
    )

    diff = bt.diff_leaves(old_leaves, new_leaves)
    byte_ranges = [
        list(bt.chunk_index_to_byte_range(i, chunk_size, row["file_size"]))
        for i in diff["mismatched_indices"]
    ]

    return {
        "integrity_ok": integrity_ok,
        "signature_ok": signature_ok,
        "sender": row["sender"],
        "stored_root": row["root_hash"],
        "recomputed_root": new_root,
        "chunk_size": chunk_size,
        "original_chunk_count": row["chunk_count"],
        "received_chunk_count": len(new_leaves),
        "original_file_size": row["file_size"],
        "received_file_size": len(data),
        "mismatched_chunks": diff["mismatched_indices"],
        "byte_ranges": byte_ranges,
        "length_changed": diff["length_changed"],
        "extra": diff["extra"],
    }


# Chain
@app.get("/api/chain/verify")
def api_chain_verify():
    return db.verify_chain()


@app.get("/api/messages/all")
def api_messages_all():
    return [_serialize_message_summary(r) for r in db.all_messages()]


# Demo
@app.post("/api/demo/tamper/{msg_id}")
def api_demo_tamper(msg_id: int):
    # Create a tampered copy of the stored original document for demo purposes.
    row = db.get_message(msg_id)
    if row is None:
        raise HTTPException(404, "Message not found.")

    with open(row["filepath"], "rb") as f:
        data = bytearray(f.read())

    if len(data) == 0:
        raise HTTPException(400, "Cannot tamper an empty file.")

    span = _find_safe_tamper_span(bytes(data))

    if span:
        start, end = span
        for i in range(start, end):
            c = data[i]
            if 65 <= c <= 90 or 97 <= c <= 122:
                data[i] = ord("X")
    else:
        start = max(0, len(data) // 3)
        run = min(40, len(data) - start)
        for i in range(start, start + run):
            data[i] ^= 0xFF

    out_name = f"tampered_{msg_id}_{row['filename']}"
    out_path = os.path.join(DEMO_DIR, out_name)
    with open(out_path, "wb") as f:
        f.write(bytes(data))

    return FileResponse(out_path, filename=out_name, media_type="application/pdf")


@app.post("/api/demo/corrupt-chain/{msg_id}")
def api_demo_corrupt_chain(msg_id: int):
    # Demo corruption chaining
    ok = db.demo_corrupt_root(msg_id)
    if not ok:
        raise HTTPException(404, "Message not found.")
    return {"corrupted": True, "id": msg_id}


# Static
app.mount("/", StaticFiles(directory=STATIC_DIR, html=True), name="static")