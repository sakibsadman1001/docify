# Docify: Document Transfer & Verification System

A web application for sending PDF documents from one user to another, where the receiver can cryptographically verify that the document they received is identical to what was sent and if not, see exactly which part of the document was altered.

Built around the Hash Algorithm BLAKE3 and Digital Signature Algorithm Ed25519, with a hash-chained version log so past records can't be tampered with.

## 1. Requirements

- Python 3.9+
- pip

## 2. Setup

```bash
cd docify
pip install -r requirements.txt
```

## 3. Run the server

```bash
uvicorn app.main:app --reload --port 8000
```

Then open http://127.0.0.1:8000 in your browser or Ctrl+Click on the link the "http://127.0.0.1:8000" on the command prompt.

There are two users, alice and bob that are pre generated. Each have their own ED25519 key pair. Users can be switched with the dropdown "Signed in as"


## 4. Instructions:

1. Send a document - Click 1. Send Document.
   - If signed in as alice you can only send to bob and vice-versa.
   - Select a file to send (can choose on from samples folder in the docify folder) and hit "Send Document".
   - On successful delivery a confirmation panel will show up with: message id, root hash, chunk, and file size.

2. View it as the receiver - Click 02. Inbox.
   - If sent from alice switch to bob and vice-versa.
   - Click on the received message and the following information will show:  root hash, chunk count, and two action buttons.

3. Verify an unmodified file (still in 02. Inbox).
   - Click "download originally sent" and upload it then click "Verify recieved document"
   - Wait for results (FOR FASTER EXECUTION HERE SEND Sample 5 since time taken for the other sample is larger due to file size).

4. Verify a tampered file (still in 02. Inbox).
   - Click Generate a tampered version, this will downloads a copy of the same document with a run of visible text mutated inside one of its content streams.
   - Upload the tampered downloaded file into "Upload the file you actually received" and click "Verify received document" again.
   - Results will differ from the unmodified document.

**Preview of the pdf's will pop up for both 3 and 4.**

5. Chain audit - Click 03. Chain audit.
   - Go to , click "Verify chain integrity" which will show a list of all messages sent and recieved.
   - Under Demo attack an instance of document sent can be chosen to corrupt which will corrupt it, and it will update the list and show that input in the Audit as "BROKEN" simulating an attack on the audit database.


## 5. Project structure

```
docverify/
├── app/
│   ├── main.py             FastAPI routes (send, inbox, verify, chain audit)
│   ├── blake3_scratch.py   BLAKE3 hash function implemented from scratch
│   ├── ed25519_scratch.py  Ed25519 signatures implemented from scratch
│   ├── blake3_tree.py      Chunking + Merkle tree construction/comparison.
│   ├── crypto_utils.py     Thin wrapper around ed25519_scratch
│   └── storage.py          SQLite storage + hash-chained log logic
├── static/
│   ├── index.html       Single-page frontend
│   ├── style.css
│   ├── app.js
│   └── vendor/          Locally bundled pdf.js
├── samples/
│   └── Has sample pdf's to test the system on. (Lecture slides)
├── data/                Created at runtime: SQLite DB + uploaded files
└── requirements.txt     fastapi, uvicorn, python-multipart, reportlab
```