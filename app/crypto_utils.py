from . import ed25519_scratch


def generate_keypair():
    # Generate a new Ed25519 key pair. Returns (private_bytes, public_bytes), each as raw 32-byte values, hex-encodable for storage.
    return ed25519_scratch.generate_keypair()


def sign(priv_bytes: bytes, message: bytes) -> bytes:
    # Sign 'message' (we pass the root hash's raw bytes) with a raw Ed25519 private key (32-byte seed).
    return ed25519_scratch.sign(priv_bytes, message)


def verify(pub_bytes: bytes, message: bytes, signature: bytes) -> bool:
    # Verify a signature against a raw Ed25519 public key returns True/False.
    return ed25519_scratch.verify(pub_bytes, message, signature)