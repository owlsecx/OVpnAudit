

from __future__ import annotations
from .deps import Dict, List, Tuple, re

# ═══════════════════════════════════════════════════════════════
# CRYPTO VOCABULARY
# ═══════════════════════════════════════════════════════════════

_OVPN_WEAK_CIPHERS = ("BF-", "DES-", "DES3", "DES-EDE", "RC2", "RC4", "CAST", "CAST5",
                      "SEED", "IDEA", "DESX")
_OVPN_AEAD = ("GCM", "CHACHA20-POLY1305", "CCM")
_OVPN_WEAK_AUTH = {"MD5": "high", "MD4": "high", "SHA1": "medium", "SHA": "medium",
                   "RIPEMD160": "medium", "SHA-1": "medium", "RSA-MD5": "high"}
_OVPN_WEAK_TLS_CIPHER = ("NULL", "EXPORT", "RC4", "DES-CBC", "-DES-", "MD5", "ANON", "ADH",
                         "AECDH", "3DES", "IDEA", "SEED")

_IKE_WEAK_ENC = {"3des": "high", "des": "high", "blowfish": "high", "cast128": "high",
                 "null": "critical", "des3": "high", "1des": "high", "idea": "high",
                 "rc5": "high"}
_IKE_WEAK_INTEG = {"md5": "high", "sha1": "medium", "sha": "medium", "md5_128": "high",
                   "sha1_160": "medium", "aesxcbc": "low", "prfmd5": "high", "prfsha1": "medium",
                   "hmac_md5": "high", "hmac_sha1": "medium"}
_IKE_WEAK_DH = {"modp768": "high", "modp1024": "high", "modp1536": "medium",
                "dh1": "high", "dh2": "high", "dh5": "medium", "modp1024s160": "high",
                "modp2048s224": "low", "modp2048s256": "low", "ecp192": "high", "ecp224": "medium",
                "dh22": "high", "dh23": "low", "dh24": "low"}
_IKE_DH_TOKENS = ("modp", "ecp", "curve", "x25519", "x448", "dh", "brainpool", "ntru", "newhope", "mlkem", "ke1_", "ke2_")

_TRIVIAL_PSKS = {"secret", "password", "changeme", "vpn", "cisco", "cisco123", "test", "1234",
                 "12345678", "sharedsecret", "presharedkey", "mysecret", "letmein", "admin",
                 "default", "qwerty", "vpnsecret", "ipsec", "strongswan", "foobar", "example",
                 "abc123", "password123", "welcome1", "p@ssw0rd"}

def split_proposals(value: str) -> List[List[str]]:
    """Split strongSwan/libreswan proposal strings into token lists."""
    v = (value or "").strip().strip('"').rstrip("!").strip()
    props: List[List[str]] = []
    for prop in re.split(r"[,\s]+", v):
        prop = prop.strip().lower().rstrip("!")
        if not prop:
            continue
        prop = prop.replace(";", "-")
        props.append([t for t in re.split(r"[-+]", prop) if t])
    return props

def classify_tokens(tokens: List[str]) -> Dict[str, List[Tuple[str, str]]]:
    res: Dict[str, List[Tuple[str, str]]] = {"enc": [], "integ": [], "dh": []}
    for t in tokens:
        base = re.sub(r"\d+$", "", t) if t.startswith(("aes", "camellia")) else t
        if t in _IKE_WEAK_ENC:
            res["enc"].append((t, _IKE_WEAK_ENC[t]))
        elif base in _IKE_WEAK_ENC:
            res["enc"].append((t, _IKE_WEAK_ENC[base]))
        if t in _IKE_WEAK_INTEG:
            res["integ"].append((t, _IKE_WEAK_INTEG[t]))
        if t in _IKE_WEAK_DH:
            res["dh"].append((t, _IKE_WEAK_DH[t]))
    return res

def proposals_have_dh(props: List[List[str]]) -> bool:
    for p in props:
        for t in p:
            if t.startswith(_IKE_DH_TOKENS) and not t.startswith("des"):
                return True
    return False

def psk_strength(psk: str) -> Tuple[int, float]:
    """Return (length, Shannon-style entropy bits estimate)."""
    s = psk or ""
    if not s:
        return 0, 0.0
    pool = 0
    if re.search(r"[a-z]", s): pool += 26
    if re.search(r"[A-Z]", s): pool += 26
    if re.search(r"[0-9]", s): pool += 10
    if re.search(r"[^A-Za-z0-9]", s): pool += 32
    import math
    return len(s), round(len(s) * math.log2(max(pool, 2)), 1)
