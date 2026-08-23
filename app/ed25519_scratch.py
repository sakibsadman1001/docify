import hashlib

P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493

_D = (-121665 * pow(121666, P - 2, P)) % P
_D2 = (2 * _D) % P

_BY = 46316835694926478169428394003475163141307993866256225615783033603165251855960
_BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202

def _inv(x):
    return pow(x, P - 2, P)

_IDENTITY_EXT = (0, 1, 1, 0)


def _to_extended(point):
    x, y = point
    return (x % P, y % P, 1, (x * y) % P)


def _to_affine(ext):
    X, Y, Z, _T = ext
    if Z == 1:
        return (X % P, Y % P)
    zinv = _inv(Z)
    return ((X * zinv) % P, (Y * zinv) % P)


def _ext_add(p1, p2):
    X1, Y1, Z1, T1 = p1
    X2, Y2, Z2, T2 = p2
    A = ((Y1 - X1) * (Y2 - X2)) % P
    B = ((Y1 + X1) * (Y2 + X2)) % P
    C = (T1 * _D2 % P * T2) % P
    D = (2 * Z1 * Z2) % P
    E = (B - A) % P
    F = (D - C) % P
    G = (D + C) % P
    H = (B + A) % P
    X3 = (E * F) % P
    Y3 = (G * H) % P
    T3 = (E * H) % P
    Z3 = (F * G) % P
    return (X3, Y3, Z3, T3)


def _ext_mul(scalar, point_ext):
    result = _IDENTITY_EXT
    addend = point_ext
    while scalar > 0:
        if scalar & 1:
            result = _ext_add(result, addend)
        addend = _ext_add(addend, addend)
        scalar >>= 1
    return result


def _ext_equal(p1, p2):
    X1, Y1, Z1, _ = p1
    X2, Y2, Z2, _ = p2
    return (X1 * Z2 - X2 * Z1) % P == 0 and (Y1 * Z2 - Y2 * Z1) % P == 0


B_EXT = _to_extended((_BX % P, _BY % P))


def _point_mul(scalar, point_affine):
    out_ext = _ext_mul(scalar, _to_extended(point_affine))
    return _to_affine(out_ext)


def _point_equal(p1, p2):
    return p1[0] == p2[0] and p1[1] == p2[1]


def _recover_x(y, sign_bit):
    y2 = y * y % P
    numerator = (y2 - 1) % P
    denominator = (_D * y2 + 1) % P
    x2 = numerator * _inv(denominator) % P

    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = (x * pow(2, (P - 1) // 4, P)) % P
    if (x * x - x2) % P != 0:
        raise ValueError("not a valid curve point (no square root exists)")

    if x == 0 and sign_bit:
        raise ValueError("invalid encoding: x=0 with sign bit set")
    if (x & 1) != sign_bit:
        x = P - x
    return x


def _encode_point(point) -> bytes:
    x, y = point
    out = bytearray(y.to_bytes(32, "little"))
    if x & 1:
        out[31] |= 0x80
    return bytes(out)


def _decode_point(data: bytes):
    if len(data) != 32:
        raise ValueError("point encoding must be exactly 32 bytes")
    sign_bit = (data[31] & 0x80) >> 7
    y = int.from_bytes(data, "little") & ((1 << 255) - 1)
    if y >= P:
        raise ValueError("invalid encoding: y >= field prime")
    x = _recover_x(y, sign_bit)
    return (x, y)


def _sha512(*parts: bytes) -> bytes:
    h = hashlib.sha512()
    for part in parts:
        h.update(part)
    return h.digest()


def _clamp_scalar(a_bytes: bytes) -> int:
    a = bytearray(a_bytes)
    a[0] &= 0xF8
    a[31] &= 0x7F
    a[31] |= 0x40
    return int.from_bytes(bytes(a), "little")


# Public API
def generate_keypair():
    import os
    seed = os.urandom(32)
    public_bytes = _public_key_from_seed(seed)
    return seed, public_bytes


def _public_key_from_seed(seed: bytes) -> bytes:
    h = _sha512(seed)
    a = _clamp_scalar(h[0:32])
    A_ext = _ext_mul(a, B_EXT)
    return _encode_point(_to_affine(A_ext))


def sign(seed: bytes, message: bytes) -> bytes:
    h = _sha512(seed)
    a = _clamp_scalar(h[0:32])
    prefix = h[32:64]

    A_ext = _ext_mul(a, B_EXT)
    A_encoded = _encode_point(_to_affine(A_ext))

    r = int.from_bytes(_sha512(prefix, message), "little") % L
    R_ext = _ext_mul(r, B_EXT)
    R_encoded = _encode_point(_to_affine(R_ext))

    k = int.from_bytes(_sha512(R_encoded, A_encoded, message), "little") % L
    s = (r + k * a) % L

    return R_encoded + s.to_bytes(32, "little")


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if len(signature) != 64 or len(public_key) != 32:
        return False

    R_encoded = signature[0:32]
    s = int.from_bytes(signature[32:64], "little")
    if s >= L:
        return False

    try:
        R = _decode_point(R_encoded)
        A = _decode_point(public_key)
    except ValueError:
        return False

    k = int.from_bytes(_sha512(R_encoded, public_key, message), "little") % L

    left_ext = _ext_mul(s, B_EXT)
    right_ext = _ext_add(_to_extended(R), _ext_mul(k, _to_extended(A)))
    return _ext_equal(left_ext, right_ext)