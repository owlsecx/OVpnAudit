

from __future__ import annotations
from .deps import Optional, base64, re

# ═══════════════════════════════════════════════════════════════
# X25519 (RFC 7748) — derive WireGuard public keys, pure python
# ═══════════════════════════════════════════════════════════════

_P25519 = 2 ** 255 - 19
_A24    = 121665

def _x25519_clamp(k: bytes) -> int:
    b = bytearray(k)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return int.from_bytes(bytes(b), "little")

def x25519(scalar: bytes, u_bytes: bytes) -> bytes:
    """Montgomery ladder scalar multiplication on Curve25519."""
    k = _x25519_clamp(scalar)
    u = int.from_bytes(u_bytes, "little") & ((1 << 255) - 1)
    p = _P25519
    x1, x2, z2, x3, z3 = u, 1, 0, u, 1
    swap = 0
    for t in range(254, -1, -1):
        kt = (k >> t) & 1
        swap ^= kt
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = kt
        a = (x2 + z2) % p
        aa = (a * a) % p
        b = (x2 - z2) % p
        bb = (b * b) % p
        e = (aa - bb) % p
        c = (x3 + z3) % p
        d = (x3 - z3) % p
        da = (d * a) % p
        cb = (c * b) % p
        x3 = pow(da + cb, 2, p)
        z3 = (x1 * pow(da - cb, 2, p)) % p
        x2 = (aa * bb) % p
        z2 = (e * (aa + _A24 * e)) % p
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    res = (x2 * pow(z2, p - 2, p)) % p
    return res.to_bytes(32, "little")

def wg_decode_key(b64: str) -> Optional[bytes]:
    s = (b64 or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=", s):
        return None
    try:
        raw = base64.b64decode(s, validate=True)
    except ValueError:
        return None
    return raw if len(raw) == 32 else None

def wg_pubkey(private_b64: str) -> Optional[str]:
    raw = wg_decode_key(private_b64)
    if raw is None:
        return None
    base = (9).to_bytes(32, "little")
    return base64.b64encode(x25519(raw, base)).decode()

def wg_key_weak(raw: bytes) -> Optional[str]:
    if raw == b"\x00" * 32:
        return "all-zero key"
    if len(set(raw)) <= 2:
        return "repeated-byte key"
    if raw == bytes(range(32)):
        return "sequential test key"
    if len(set(raw)) < 12:
        return "very low byte diversity (" + str(len(set(raw))) + " distinct bytes)"
    return None

def _x25519_selftest() -> bool:
    """RFC 7748 §5.2 test vector."""
    k = bytes.fromhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
    u = bytes.fromhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
    want = "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
    return x25519(k, u).hex() == want
