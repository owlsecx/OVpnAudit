

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Tuple, re

# ═══════════════════════════════════════════════════════════════
# IPSEC PARSERS (ipsec.conf / swanctl.conf / ipsec.secrets)
# ═══════════════════════════════════════════════════════════════

def parse_ipsec_conf(text: str) -> Dict[str, Any]:
    """strongSwan (stroke) / libreswan ipsec.conf → setup + conns (with also= resolution)."""
    setup: Dict[str, Tuple[int, str]] = {}
    conns: Dict[str, Dict[str, Tuple[int, str]]] = {}
    cur: Optional[Dict[str, Tuple[int, str]]] = None
    includes: List[str] = []
    for no, raw in enumerate(text.splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        line = raw.split("#", 1)[0].rstrip() if "#" in raw and '"' not in raw else raw.rstrip()
        if not line.strip():
            continue
        if not raw[0].isspace():
            parts = line.split()
            kw = parts[0].lower()
            if kw == "config" and len(parts) > 1 and parts[1] == "setup":
                cur = setup
            elif kw == "conn" and len(parts) > 1:
                cur = conns.setdefault(parts[1], {})
            elif kw == "include" and len(parts) > 1:
                includes.append(parts[1]); cur = None
            elif kw == "version":
                cur = None
            elif "=" in line and cur is not None:
                k, v = line.split("=", 1)
                cur[k.strip().lower()] = (no, v.strip().strip('"'))
            else:
                cur = None
            continue
        if cur is None or "=" not in line:
            continue
        k, v = line.strip().split("=", 1)
        cur[k.strip().lower()] = (no, v.strip().strip('"'))
    # resolve also= and %default inheritance
    default = conns.get("%default", {})
    resolved: Dict[str, Dict[str, Tuple[int, str]]] = {}
    for name, c in conns.items():
        if name == "%default":
            continue
        merged: Dict[str, Tuple[int, str]] = dict(default)
        seen = set()
        stack = [x for x in c.get("also", (0, ""))[1].split() if x]
        while stack:
            a = stack.pop(0)
            if a in seen or a not in conns:
                continue
            seen.add(a)
            for k2, v2 in conns[a].items():
                merged.setdefault(k2, v2)
            stack.extend(x for x in conns[a].get("also", (0, ""))[1].split() if x)
        merged.update(c)
        resolved[name] = merged
    return {"setup": setup, "conns": resolved, "includes": includes,
            "has_default": "%default" in conns}

def parse_swanctl(text: str) -> Dict[str, Any]:
    """swanctl.conf brace syntax → flat dotted dict {path: (line, value)}."""
    flat: Dict[str, Tuple[int, str]] = {}
    stack: List[str] = []
    errors: List[str] = []
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        while line:
            m = re.match(r"^([A-Za-z0-9_.%-]+)\s*\{(.*)$", line)
            if m:
                stack.append(m.group(1))
                line = m.group(2).strip()
                continue
            if line.startswith("}"):
                if stack:
                    stack.pop()
                else:
                    errors.append("line " + str(no) + ": unbalanced }")
                line = line[1:].strip()
                continue
            m = re.match(r"^([A-Za-z0-9_.-]+)\s*=\s*(.*?)\s*$", line)
            if m:
                val = m.group(2)
                rest = ""
                if "}" in val and not val.startswith('"'):
                    val, rest = val.split("}", 1)
                    rest = "}" + rest
                flat[".".join(stack + [m.group(1)])] = (no, val.strip().strip('"'))
                line = rest.strip()
                continue
            if line.startswith("include"):
                line = ""
                continue
            errors.append("line " + str(no) + ": cannot parse '" + line[:40] + "'")
            line = ""
    if stack:
        errors.append("unclosed section(s): " + ".".join(stack))
    return {"flat": flat, "errors": errors}

def parse_ipsec_secrets(text: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("include"):
            continue
        m = re.match(r'^(.*?):\s*(PSK|XAUTH|EAP|NTLM|RSA|ECDSA|BLISS|P12|PIN|PPK)\s+(.*)$', line, re.I)
        if not m:
            continue
        val = m.group(3).strip()
        if val.startswith('"'):
            mm = re.match(r'^"((?:[^"\\]|\\.)*)"', val)
            val = mm.group(1) if mm else val.strip('"')
        elif val.startswith("0s") or val.startswith("0x"):
            pass
        else:
            val = val.split()[0] if val else ""
        out.append({"line": no, "ids": m.group(1).strip(), "type": m.group(2).upper(), "value": val})
    return out

def looks_like_ipsec(text: str) -> bool:
    return bool(re.search(r"^conn\s+\S+", text, re.M)) or bool(re.search(r"^config\s+setup", text, re.M))

def looks_like_swanctl(text: str) -> bool:
    return bool(re.search(r"^\s*(connections|secrets|pools|authorities)\s*\{", text, re.M))

def looks_like_secrets(text: str) -> bool:
    return bool(re.search(r":\s*(PSK|XAUTH|EAP|RSA|ECDSA)\s", text))
