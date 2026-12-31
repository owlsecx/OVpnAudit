from __future__ import annotations

import re
from pathlib import Path

# ═══════════════════════════════════════════════════════════════
# IS IT A CONFIGURATION OF THIS PRODUCT AT ALL?
# ═══════════════════════════════════════════════════════════════

# One setting that only such a configuration has is enough. A file without any
# is not graded: no finding in it would look like a hardened system.
_KNOWN = re.compile(r"""^\s*\[(?:Interface|Peer)\]\s*$ | ^\s*(?:dev\s+(?:tun|tap)|dev-type\s|remote\s+\S+|proto\s+(?:udp|tcp)|client\s*$|tls-client|tls-server|(?:server|ifconfig)\s+[\d.]+|(?:ca|cert|key|dh|tls-auth|tls-crypt(?:-v2)?|auth-user-pass|pkcs12|secret|cipher|data-ciphers|ncp-ciphers|tls-cipher|crl-verify|verify-x509-name|client-config-dir)\s+\S+|port\s+\d+|push\s+"|script-security|persist-(?:tun|key)|keepalive\s+\d|compress|comp-lzo|remote-cert-tls|nobind|auth\s+(?:SHA|MD5|none)|management\s) | ^\s*<(?:ca|cert|key|tls-auth|tls-crypt|connection)> | ^\s*(?:conn\s+\S+|config\s+setup|ca\s+\S+\s*$) | ^\s*(?:connections|secrets|pools|authorities|charon\w*)\s*\{ | :\s*(?:PSK|RSA|EAP|XAUTH|ECDSA|PKCS8|P12|PIN|NTLM)\b""", re.I | re.M | re.X)
_LIMIT = 2_000_000


def why_unknown(path) -> str:
    """Reason why a file or directory cannot be graded, "" if it can."""
    path = Path(path)
    try:
        files = [path] if path.is_file() else sorted(p for p in path.rglob("*") if p.is_file())[:2000]
    except OSError as e:
        return e.strerror or str(e)
    if not files:
        return "empty directory" if path.is_dir() else "not found"
    denied = ""
    for p in files:
        try:
            with open(p, "rb") as fh:
                text = fh.read(_LIMIT).decode("utf-8", "replace")
        except OSError as e:
            denied = e.strerror or str(e)
            continue
        if _KNOWN.search(text):
            return ""
    return denied or "no VPN setting in it"
