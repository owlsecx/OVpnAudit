

from __future__ import annotations
from .deps import List, re

# ═══════════════════════════════════════════════════════════════
# SECRET MASKING
# ═══════════════════════════════════════════════════════════════

_SECRET_DIRECTIVES = ("privatekey", "presharedkey", "secret", "psk", "password",
                      "passphrase", "xauth", "eap")

def mask_secret(value: str, keep: int = 4) -> str:
    """Mask a secret value: keep a short prefix + length hint."""
    v = (value or "").strip().strip('"').strip("'")
    if not v:
        return "<empty>"
    if len(v) <= keep + 2:
        return "*" * len(v) + f" (len={len(v)})"
    return v[:keep] + "…" + "*" * 6 + f" (len={len(v)})"

def mask_line(line: str) -> str:
    """Mask secrets inside a single configuration line for safe display."""
    s = line.rstrip("\n")
    m = re.match(r"^(\s*)(PrivateKey|PresharedKey)(\s*=\s*)(\S+)(.*)$", s, re.I)
    if m:
        return m.group(1) + m.group(2) + m.group(3) + mask_secret(m.group(4)) + m.group(5)
    m = re.match(r"^(.*?:\s*(?:PSK|XAUTH|EAP|RSA|ECDSA|PIN|P12|NTLM)\s+)(\"[^\"]*\"|\S+)(.*)$", s, re.I)
    if m:
        return m.group(1) + '"' + mask_secret(m.group(2)) + '"' + m.group(3)
    m = re.match(r"^(\s*(?:secret|psk|password|passphrase)\s*=\s*)(.+)$", s, re.I)
    if m:
        return m.group(1) + mask_secret(m.group(2))
    if re.match(r"^\s*-----(BEGIN|END)", s):
        return s
    if re.fullmatch(r"\s*[A-Za-z0-9+/=]{40,}\s*", s) or re.fullmatch(r"\s*[0-9a-fA-F]{32,}\s*", s):
        return "  <key material masked, " + str(len(s.strip())) + " chars>"
    return s

def mask_text(text: str) -> str:
    out: List[str] = []
    in_block = False
    for ln in text.splitlines():
        low = ln.strip().lower()
        if re.match(r"^<(key|tls-auth|tls-crypt|tls-crypt-v2|secret|pkcs12|auth-user-pass)>$", low):
            in_block = True
            out.append(ln)
            out.append("    <inline secret masked>")
            continue
        if in_block:
            if re.match(r"^</[a-z0-9-]+>$", low):
                in_block = False
                out.append(ln)
            continue
        out.append(mask_line(ln))
    return "\n".join(out)
