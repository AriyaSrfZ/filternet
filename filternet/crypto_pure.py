import base64
import os
import secrets
import uuid

_P = (1 << 255) - 19
_A24 = 121665
_BASE_U = 9


def _clamp_scalar(k_bytes):
    b = bytearray(k_bytes)
    if len(b) != 32:
        raise ValueError("X25519 key must be 32 bytes")
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return bytes(b)


def _decode_u(u_bytes):
    b = bytearray(u_bytes)
    if len(b) != 32:
        raise ValueError("X25519 coordinate must be 32 bytes")
    b[31] &= 127
    return int.from_bytes(b, "little")


def _cswap(swap, x2, x3):
    mask = 0 if swap == 0 else -1
    dummy = (x2 ^ x3) & mask
    return x2 ^ dummy, x3 ^ dummy


def x25519(k_bytes, u_bytes):
    k_clamped = _clamp_scalar(k_bytes)
    k = int.from_bytes(k_clamped, "little")
    u = _decode_u(u_bytes)
    x1 = u % _P
    x2 = 1
    z2 = 0
    x3 = x1
    z3 = 1
    swap = 0
    for t in range(254, -1, -1):
        kt = (k >> t) & 1
        swap ^= kt
        x2, x3 = _cswap(swap, x2, x3)
        z2, z3 = _cswap(swap, z2, z3)
        swap = kt
        a = (x2 + z2) % _P
        aa = (a * a) % _P
        b = (x2 - z2) % _P
        bb = (b * b) % _P
        e = (aa - bb) % _P
        c = (x3 + z3) % _P
        d = (x3 - z3) % _P
        da = (d * a) % _P
        cb = (c * b) % _P
        x3 = pow((da + cb) % _P, 2, _P)
        z3 = (x1 * pow((da - cb) % _P, 2, _P)) % _P
        x2 = (aa * bb) % _P
        z2 = (e * ((aa + _A24 * e) % _P)) % _P
    x2, x3 = _cswap(swap, x2, x3)
    z2, z3 = _cswap(swap, z2, z3)
    res = (x2 * pow(z2, _P - 2, _P)) % _P
    return res.to_bytes(32, "little")


def x25519_base(k_bytes):
    u_base = _BASE_U.to_bytes(32, "little")
    return x25519(k_bytes, u_base)


def b64url_nopad(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text):
    pad = "=" * ((-len(text)) % 4)
    return base64.urlsafe_b64decode(text + pad)


def generate_reality_keypair():
    priv_raw = _clamp_scalar(os.urandom(32))
    pub_raw = x25519_base(priv_raw)
    priv_b64 = b64url_nopad(priv_raw)
    pub_b64 = b64url_nopad(pub_raw)
    return {
        "private_key": priv_b64,
        "public_key": pub_b64,
        "password": pub_b64,
    }


def derive_reality_public(private_key_b64):
    priv_raw = b64url_decode(private_key_b64)
    return b64url_nopad(x25519_base(priv_raw))


def generate_wireguard_keypair():
    priv_raw = _clamp_scalar(os.urandom(32))
    pub_raw = x25519_base(priv_raw)
    return {
        "private_key": base64.b64encode(priv_raw).decode("ascii"),
        "public_key": base64.b64encode(pub_raw).decode("ascii"),
    }


def generate_wireguard_psk():
    return base64.b64encode(os.urandom(32)).decode("ascii")


def generate_uuid():
    return str(uuid.uuid4())


def generate_short_id(length_bytes=8):
    n = max(1, min(8, int(length_bytes)))
    return secrets.token_hex(n)


def generate_password(length=20):
    alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    return "".join(secrets.choice(alphabet) for _ in range(max(8, int(length))))


def generate_ss2022_psk(method="2022-blake3-aes-128-gcm"):
    size = 16 if "128" in method else 32
    return base64.b64encode(os.urandom(size)).decode("ascii")
