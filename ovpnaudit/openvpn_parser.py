

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Tuple, re

# ═══════════════════════════════════════════════════════════════
# OPENVPN PARSER
# ═══════════════════════════════════════════════════════════════

_OVPN_INLINE_TAGS = ("ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2",
                     "secret", "dh", "pkcs12", "extra-certs", "crl-verify",
                     "auth-user-pass", "http-proxy-user-pass", "peer-fingerprint")
_OVPN_SECRET_TAGS = ("key", "tls-auth", "tls-crypt", "tls-crypt-v2", "secret", "pkcs12",
                     "auth-user-pass", "http-proxy-user-pass")

def parse_openvpn(text: str) -> Dict[str, Any]:
    """Parse an OpenVPN config into directives + inline blocks."""
    directives: Dict[str, List[Tuple[int, List[str]]]] = {}
    inline: Dict[str, Tuple[int, int]] = {}
    order: List[str] = []
    in_tag: Optional[str] = None
    tag_start = 0
    tag_lines = 0
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if in_tag:
            if line.lower() == "</" + in_tag + ">":
                inline[in_tag] = (tag_start, tag_lines)
                in_tag = None
            else:
                tag_lines += 1
            continue
        m = re.match(r"^<([a-z0-9-]+)>$", line, re.I)
        if m and m.group(1).lower() in _OVPN_INLINE_TAGS:
            in_tag = m.group(1).lower()
            tag_start, tag_lines = no, 0
            continue
        if not line or line[0] in "#;":
            continue
        line = re.split(r"\s[#;]", line, maxsplit=1)[0].strip()
        if line.startswith("--"):
            line = line[2:]
        try:
            parts = _ovpn_split(line)
        except ValueError:
            parts = line.split()
        if not parts:
            continue
        key = parts[0].lower()
        directives.setdefault(key, []).append((no, parts[1:]))
        order.append(key)
    return {"directives": directives, "inline": inline, "order": order,
            "unterminated": in_tag}

def _ovpn_split(line: str) -> List[str]:
    out: List[str] = []
    cur = ""
    q: Optional[str] = None
    i = 0
    while i < len(line):
        ch = line[i]
        if q:
            if ch == q:
                q = None
            elif ch == "\\" and i + 1 < len(line):
                i += 1
                cur += line[i]
            else:
                cur += ch
        elif ch in "\"'":
            q = ch
        elif ch.isspace():
            if cur:
                out.append(cur)
                cur = ""
        else:
            cur += ch
        i += 1
    if q:
        raise ValueError("unterminated quote")
    if cur:
        out.append(cur)
    return out

class OVPNConf:
    """Convenience accessor over a parsed OpenVPN configuration."""

    def __init__(self, parsed: Dict[str, Any]) -> None:
        self.d: Dict[str, List[Tuple[int, List[str]]]] = parsed["directives"]
        self.inline: Dict[str, Tuple[int, int]] = parsed["inline"]
        self.parsed = parsed

    def has(self, k: str) -> bool:
        return k in self.d or k in self.inline

    def first(self, k: str) -> Tuple[int, List[str]]:
        v = self.d.get(k)
        return v[-1] if v else (0, [])

    def arg(self, k: str, i: int = 0, default: str = "") -> str:
        _, a = self.first(k)
        return a[i] if len(a) > i else default

    def line(self, k: str) -> int:
        if k in self.d:
            return self.d[k][-1][0]
        if k in self.inline:
            return self.inline[k][0]
        return 0

    def all(self, k: str) -> List[Tuple[int, List[str]]]:
        return self.d.get(k, [])

    def role(self) -> str:
        if any(self.has(k) for k in ("server", "server-bridge", "tls-server")):
            return "server"
        if self.arg("mode") == "server":
            return "server"
        if any(self.has(k) for k in ("client", "tls-client", "remote", "pull")):
            return "client"
        if self.has("secret"):
            return "p2p"
        return "unknown"

    def pushes(self) -> List[Tuple[int, str]]:
        return [(n, " ".join(a)) for n, a in self.all("push")]

def looks_like_openvpn(text: str) -> bool:
    keys = re.findall(r"^\s*(?:--)?([a-z][a-z0-9-]+)\b", text, re.M | re.I)
    s = set(k.lower() for k in keys)
    hits = s & {"dev", "proto", "remote", "client", "server", "ca", "cert", "tls-auth",
                "cipher", "data-ciphers", "persist-key", "persist-tun", "comp-lzo",
                "tls-crypt", "ifconfig-pool-persist", "keepalive", "remote-cert-tls",
                "nobind", "resolv-retry", "dh", "verb", "auth"}
    return len(hits) >= 3 or bool(re.search(r"^\s*<ca>\s*$", text, re.M))
