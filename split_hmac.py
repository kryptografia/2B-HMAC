"""
HMAC-SHA256 implemented from scratch, plus a "split" variant:
the message is split byte by byte (even / odd positions) into two parts,
each part is signed separately with HMAC, and the two tags are bound
together by a final HMAC (see split_hmac).

Only basic built-ins are used (int arithmetic, bytes/bytearray, len, range).
No hashlib, hmac, struct or other library modules.
"""

# ---------------------------------------------------------------------------
# SHA-256 (FIPS 180-4)
# ---------------------------------------------------------------------------

MASK32 = 0xFFFFFFFF

# First 32 bits of the fractional parts of the cube roots of the first 64 primes.
K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]

# First 32 bits of the fractional parts of the square roots of the first 8 primes.
H0 = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]

SHA256_BLOCK_SIZE = 64   # bytes
SHA256_DIGEST_SIZE = 32  # bytes


def _rotr(x, n):
    """Rotate a 32-bit word right by n bits."""
    return ((x >> n) | (x << (32 - n))) & MASK32


def _be_bytes_to_word(b, i):
    """Read a big-endian 32-bit word from b[i:i+4]."""
    return (b[i] << 24) | (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3]


def _word_to_be_bytes(w, n):
    """Write integer w as n big-endian bytes."""
    out = bytearray(n)
    for i in range(n - 1, -1, -1):
        out[i] = w & 0xFF
        w >>= 8
    return out


def _pad(message):
    """Append 0x80, zeros, and the 64-bit big-endian bit length."""
    ml_bits = len(message) * 8
    padded = bytearray(message)
    padded.append(0x80)
    while len(padded) % SHA256_BLOCK_SIZE != 56:
        padded.append(0x00)
    padded += _word_to_be_bytes(ml_bits, 8)
    return padded


def _compress(state, block):
    """Process one 64-byte block and return the updated state."""
    w = [0] * 64
    for t in range(16):
        w[t] = _be_bytes_to_word(block, t * 4)
    for t in range(16, 64):
        s0 = _rotr(w[t - 15], 7) ^ _rotr(w[t - 15], 18) ^ (w[t - 15] >> 3)
        s1 = _rotr(w[t - 2], 17) ^ _rotr(w[t - 2], 19) ^ (w[t - 2] >> 10)
        w[t] = (w[t - 16] + s0 + w[t - 7] + s1) & MASK32

    a, b, c, d, e, f, g, h = state

    for t in range(64):
        S1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
        ch = (e & f) ^ ((~e) & g)
        temp1 = (h + S1 + ch + K[t] + w[t]) & MASK32
        S0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        temp2 = (S0 + maj) & MASK32

        h = g
        g = f
        f = e
        e = (d + temp1) & MASK32
        d = c
        c = b
        b = a
        a = (temp1 + temp2) & MASK32

    return [
        (state[0] + a) & MASK32, (state[1] + b) & MASK32,
        (state[2] + c) & MASK32, (state[3] + d) & MASK32,
        (state[4] + e) & MASK32, (state[5] + f) & MASK32,
        (state[6] + g) & MASK32, (state[7] + h) & MASK32,
    ]


def sha256(message):
    """Return the 32-byte SHA-256 digest of `message` (bytes)."""
    padded = _pad(message)
    state = list(H0)
    for i in range(0, len(padded), SHA256_BLOCK_SIZE):
        state = _compress(state, padded[i:i + SHA256_BLOCK_SIZE])
    digest = bytearray()
    for word in state:
        digest += _word_to_be_bytes(word, 4)
    return bytes(digest)


# ---------------------------------------------------------------------------
# HMAC (RFC 2104):  HMAC(K, m) = H((K' ^ opad) || H((K' ^ ipad) || m))
# ---------------------------------------------------------------------------

IPAD = 0x36
OPAD = 0x5C


def hmac_sha256(key, message):
    """Return the 32-byte HMAC-SHA256 tag of `message` under `key`."""
    # Keys longer than the block size are hashed first.
    if len(key) > SHA256_BLOCK_SIZE:
        key = sha256(key)
    # Then right-padded with zeros to the block size.
    key = bytes(key) + bytes(SHA256_BLOCK_SIZE - len(key))

    inner_key = bytes(k ^ IPAD for k in key)
    outer_key = bytes(k ^ OPAD for k in key)

    inner_hash = sha256(inner_key + message)
    return sha256(outer_key + inner_hash)


# ---------------------------------------------------------------------------
# The twist: split the message byte by byte into two parts, sign each part.
# ---------------------------------------------------------------------------

def split_message(message):
    """Interleaved split: even-indexed bytes -> part 1, odd-indexed -> part 2.

    The split is injective: (part1, part2) determine the message uniquely
    (len(part1) - len(part2) is always 0 or 1), so different messages
    always give different pairs of parts.
    """
    return message[0::2], message[1::2]


def join_message(part1, part2):
    """Inverse of split_message."""
    out = bytearray()
    for i in range(len(part1)):
        out.append(part1[i])
        if i < len(part2):
            out.append(part2[i])
    return bytes(out)


def naive_split_hmac(key, message):
    """INSECURE: 64-byte tag HMAC(key, part1) || HMAC(key, part2).

    The parts are not bound together, so parts (and their tag halves) of two
    signed messages can be mixed into a valid tag for an unsigned message.
    Kept only for comparison / demonstration.
    """
    part1, part2 = split_message(message)
    return hmac_sha256(key, part1) + hmac_sha256(key, part2)


def derive_keys(key):
    """Derive three independent-looking subkeys from the master key."""
    return (
        hmac_sha256(key, b"part-1"),
        hmac_sha256(key, b"part-2"),
        hmac_sha256(key, b"combine"),
    )


def split_hmac(key, message):
    """Two-level split HMAC, 32-byte tag:

        T1  = HMAC(K1, part1)
        T2  = HMAC(K2, part2)        (T1 and T2 are independent computations)
        tag = HMAC(K3, T1 || T2)

    Distinct messages -> distinct (part1, part2) -> (T1, T2) distinct except
    with negligible probability -> the outer HMAC sees a fresh input.
    Separate K1/K2 stop the two parts from being swapped with each other;
    the outer HMAC binds the parts, so mixing parts of messages fails.
    """
    k1, k2, k3 = derive_keys(key)
    part1, part2 = split_message(message)
    t1 = hmac_sha256(k1, part1)
    t2 = hmac_sha256(k2, part2)
    return hmac_sha256(k3, t1 + t2)


def constant_time_equal(a, b):
    """Compare two byte strings without returning early on the first mismatch."""
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0


def verify_split_hmac(key, message, tag):
    """Check a tag produced by split_hmac."""
    return constant_time_equal(split_hmac(key, message), tag)


def to_hex(data):
    digits = "0123456789abcdef"
    return "".join(digits[b >> 4] + digits[b & 0x0F] for b in data)


if __name__ == "__main__":
    import sys

    if len(sys.argv) != 3:
        print("usage: python split_hmac.py <key> <message>")
        sys.exit(1)

    key = sys.argv[1].encode()
    msg = sys.argv[2].encode()
    part1, part2 = split_message(msg)
    k1, k2, k3 = derive_keys(key)
    t1 = hmac_sha256(k1, part1)
    t2 = hmac_sha256(k2, part2)

    print("part 1 (even bytes):", part1)
    print("part 2 (odd bytes) :", part2)
    print("T1 = HMAC(K1, p1)  :", to_hex(t1))
    print("T2 = HMAC(K2, p2)  :", to_hex(t2))
    print("tag = HMAC(K3,T1T2):", to_hex(split_hmac(key, msg)))
    print("plain HMAC (ref)   :", to_hex(hmac_sha256(key, msg)))
