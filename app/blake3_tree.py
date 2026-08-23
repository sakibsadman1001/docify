from . import blake3_scratch

# BLAKE3's own internal chunk size is 1024 bytes.
CHUNK_SIZE = 1024


def chunk_bytes(data: bytes, chunk_size: int = CHUNK_SIZE):
    # Split raw bytes into fixed-size chunks.
    if len(data) == 0:
        return [b""]
    return [data[i:i + chunk_size] for i in range(0, len(data), chunk_size)]


def hash_chunk(chunk: bytes) -> str:
    # BLAKE3 hash of a single chunk's raw bytes -> hex digest (leaf hash)
    return blake3_scratch.blake3_hex(chunk)


def leaves_from_bytes(data: bytes, chunk_size: int = CHUNK_SIZE):
    # Return (leaf_hashes, raw_chunks) for a document's bytes.
    chunks = chunk_bytes(data, chunk_size)
    leaves = [hash_chunk(c) for c in chunks]
    return leaves, chunks


def combine(left_hex: str, right_hex: str) -> str:
    # Parent node hash = BLAKE3(left_child_hash || right_child_hash).
    combined = bytes.fromhex(left_hex) + bytes.fromhex(right_hex)
    return blake3_scratch.blake3_hex(combined)


def build_tree(leaf_hashes):
    # Build the full tree bottom-up from leaf hashes.
    if not leaf_hashes:
        leaf_hashes = [hash_chunk(b"")]
    levels = [list(leaf_hashes)]
    current = levels[0]
    while len(current) > 1:
        nxt = []
        for i in range(0, len(current), 2):
            if i + 1 < len(current):
                nxt.append(combine(current[i], current[i + 1]))
            else:
                nxt.append(current[i])
        levels.append(nxt)
        current = nxt
    return levels


def root_of(levels) -> str:
    return levels[-1][0]


def hash_document(data: bytes, chunk_size: int = CHUNK_SIZE):
    # Convenience: hash a whole document, returning everything the rest of the system needs to store.
    leaves, chunks = leaves_from_bytes(data, chunk_size)
    levels = build_tree(leaves)
    return {
        "leaves": leaves,
        "root": root_of(levels),
        "chunk_size": chunk_size,
        "chunk_count": len(chunks),
        "file_size": len(data),
    }


def diff_leaves(old_leaves, new_leaves):
    # Compare two leaf-hash lists (old = stored/original, new = the file the receiver actually has) and report exactly which chunks differ.
    # Returns a dict with:
    #   1. mismatched_indices: chunk indices whose hash differs
    #   2. length_changed: whether the two documents have a different chunk count
    #   3. extra: description of any appended/truncated.
    min_len = min(len(old_leaves), len(new_leaves))
    mismatched = [i for i in range(min_len) if old_leaves[i] != new_leaves[i]]

    length_changed = len(old_leaves) != len(new_leaves)
    extra = None
    if length_changed:
        if len(new_leaves) > len(old_leaves):
            extra = {"kind": "appended", "from_chunk": min_len, "to_chunk": len(new_leaves)}
        else:
            extra = {"kind": "truncated", "from_chunk": min_len, "to_chunk": len(old_leaves)}

    return {
        "mismatched_indices": mismatched,
        "length_changed": length_changed,
        "extra": extra,
    }


def chunk_index_to_byte_range(index: int, chunk_size: int, file_size: int):
    start = index * chunk_size
    end = min(start + chunk_size, file_size)
    return start, end