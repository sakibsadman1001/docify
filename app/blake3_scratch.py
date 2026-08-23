MASK32 = 0xFFFFFFFF

# Initialization vector identical to BLAKE2s's IV, which is in turn the fractional parts of the square roots of the first 8 primes.
IV = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
]

MSG_PERMUTATION = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]

# Domain-separation flags.
CHUNK_START = 1 << 0
CHUNK_END = 1 << 1
PARENT = 1 << 2
ROOT = 1 << 3

CHUNK_LEN = 1024
BLOCK_LEN = 64
OUT_LEN = 32  # 256-bit digest, this project's fixed output size.


def _rotr32(x, n):
    return ((x >> n) | (x << (32 - n))) & MASK32


def _g(state, a, b, c, d, mx, my):
    # The core 'quarter round' mixing function, applied to four of the 16 words of 'state' at a time.
    state[a] = (state[a] + state[b] + mx) & MASK32
    state[d] = _rotr32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & MASK32
    state[b] = _rotr32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b] + my) & MASK32
    state[d] = _rotr32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & MASK32
    state[b] = _rotr32(state[b] ^ state[c], 7)


def _round(state, m):
    # Mix the four columns.
    _g(state, 0, 4, 8, 12, m[0], m[1])
    _g(state, 1, 5, 9, 13, m[2], m[3])
    _g(state, 2, 6, 10, 14, m[4], m[5])
    _g(state, 3, 7, 11, 15, m[6], m[7])
    # Mix the four diagonals.
    _g(state, 0, 5, 10, 15, m[8], m[9])
    _g(state, 1, 6, 11, 12, m[10], m[11])
    _g(state, 2, 7, 8, 13, m[12], m[13])
    _g(state, 3, 4, 9, 14, m[14], m[15])


def _permute(m):
    return [m[MSG_PERMUTATION[i]] for i in range(16)]


def _words_from_bytes(block: bytes):
    # A 64-byte block -> 16 little-endian 32-bit words, zero-padded if the final block of a chunk is short.
    padded = block + b"\x00" * (BLOCK_LEN - len(block))
    return [
        int.from_bytes(padded[i * 4:i * 4 + 4], "little") for i in range(16)
    ]


def compress(chaining_value, block_words, counter, block_len, flags):
    # The heart of BLAKE3. Runs the 16-word state through 7 rounds of mixing and returns 16 output words: the first 8 are this call's chaining value.
    counter_low = counter & MASK32
    counter_high = (counter >> 32) & MASK32

    state = (
        list(chaining_value)
        + list(IV[0:4])
        + [counter_low, counter_high, block_len, flags]
    )
    block = list(block_words)

    for round_idx in range(7):
        _round(state, block)
        if round_idx < 6:
            block = _permute(block)

    out = [0] * 16
    for i in range(8):
        out[i] = state[i] ^ state[i + 8]
        out[i + 8] = state[i + 8] ^ chaining_value[i]
    return out


class _ChunkState:
    # Accumulates up to 1024 bytes (16 blocks) for a single chunk.
    def __init__(self, chunk_counter):
        self.chaining_value = list(IV)
        self.chunk_counter = chunk_counter
        self.block = b""
        self.blocks_compressed = 0
        self.bytes_consumed = 0

    def _start_flag(self):
        return CHUNK_START if self.blocks_compressed == 0 else 0

    def update(self, data: bytes):
        i = 0
        while i < len(data):
            if len(self.block) == BLOCK_LEN:
                words = _words_from_bytes(self.block)
                out = compress(
                    self.chaining_value, words, self.chunk_counter,
                    BLOCK_LEN, self._start_flag(),
                )
                self.chaining_value = out[0:8]
                self.blocks_compressed += 1
                self.block = b""

            take = min(BLOCK_LEN - len(self.block), len(data) - i)
            self.block += data[i:i + take]
            self.bytes_consumed += take
            i += take

    def output(self):
        # Finalize this chunk: compress its last block with the CHUNK_END flag set.
        words = _words_from_bytes(self.block)
        flags = self._start_flag() | CHUNK_END
        return _Output(
            list(self.chaining_value), words, self.chunk_counter,
            len(self.block), flags,
        )


class _Output:
    # Represents the not-yet-finalized result of either a chunk or a parent node.

    def __init__(self, input_chaining_value, block_words, counter, block_len, flags):
        self.input_chaining_value = input_chaining_value
        self.block_words = block_words
        self.counter = counter
        self.block_len = block_len
        self.flags = flags

    def chaining_value(self):
        return compress(
            self.input_chaining_value, self.block_words, self.counter,
            self.block_len, self.flags,
        )[0:8]

    def root_bytes(self, length=OUT_LEN):
        # Only called on the single top-of-tree output. Produces the final digest with the ROOT flag set.
        out_words = compress(
            self.input_chaining_value, self.block_words, self.counter,
            self.block_len, self.flags | ROOT,
        )
        out_bytes = b"".join(w.to_bytes(4, "little") for w in out_words[0:8])
        return out_bytes[:length]


def _parent_output(left_cv, right_cv, flags=0):
    # Combine two child chaining values into a not-yet-finalized parent node output.
    return _Output(list(IV), left_cv + right_cv, 0, BLOCK_LEN, PARENT | flags)


def _largest_power_of_two_leq(n):
    p = 1
    while p * 2 <= n:
        p *= 2
    return p


def _chunks_from_bytes(data: bytes):
    if len(data) == 0:
        return [b""]
    return [data[i:i + CHUNK_LEN] for i in range(0, len(data), CHUNK_LEN)]


def _chunk_output(chunk_bytes: bytes, chunk_counter: int) -> _Output:
    state = _ChunkState(chunk_counter)
    state.update(chunk_bytes)
    return state.output()


def _recursive_tree_output(chunks, chunk_counter_start):
    # Recursively fold a list of raw chunk byte-strings into a single not yet finalized tree output.
    if len(chunks) == 1:
        return _chunk_output(chunks[0], chunk_counter_start)

    split = _largest_power_of_two_leq(len(chunks) - 1) if len(chunks) > 1 else 1
    # BLAKE3's actual rule is that left subtree size = largest power of two strictly less than the total chunk count.
    split = _largest_power_of_two_leq(len(chunks) - 1)
    if split == 0:
        split = 1

    left_chunks = chunks[:split]
    right_chunks = chunks[split:]

    left_output = _recursive_tree_output(left_chunks, chunk_counter_start)
    right_output = _recursive_tree_output(right_chunks, chunk_counter_start + split)

    left_cv = left_output.chaining_value()
    right_cv = right_output.chaining_value()
    return _parent_output(left_cv, right_cv)


def blake3_bytes(data: bytes, length: int = OUT_LEN) -> bytes:
    # Hash 'data' with BLAKE3 (unkeyed mode) and return 'length' bytes of digest.
    chunks = _chunks_from_bytes(data)
    root_output = _recursive_tree_output(chunks, 0)
    return root_output.root_bytes(length)


def blake3_hex(data: bytes, length: int = OUT_LEN) -> str:
    return blake3_bytes(data, length).hex()