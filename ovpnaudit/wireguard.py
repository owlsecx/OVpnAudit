

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, Tuple, ipaddress, re
from .config import CONFIG
from .masking import mask_secret
from .openvpn_checks import _check_ref_perm
from .rules import finding
from .x25519 import wg_decode_key, wg_key_weak, wg_pubkey

# ═══════════════════════════════════════════════════════════════
# WIREGUARD PARSER
# ═══════════════════════════════════════════════════════════════

def parse_wireguard(text: str) -> Dict[str, Any]:
    """Parse wg / wg-quick INI into an Interface dict + list of Peers."""
    iface: Dict[str, List[Tuple[int, str]]] = {}
    peers: List[Dict[str, Any]] = []
    cur: Optional[Dict[str, List[Tuple[int, str]]]] = None
    errors: List[str] = []
    section_name = ""
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        m = re.match(r"^\[(\w+)\]$", line)
        if m:
            section_name = m.group(1).lower()
            if section_name == "interface":
                cur = iface
            elif section_name == "peer":
                p: Dict[str, Any] = {"_line": no}
                peers.append(p)
                cur = p
            else:
                errors.append("line " + str(no) + ": unknown section [" + m.group(1) + "]")
                cur = None
            continue
        if "=" not in line:
            errors.append("line " + str(no) + ": not key = value")
            continue
        k, v = line.split("=", 1)
        k = k.strip().lower()
        v = v.split("#", 1)[0].strip() if k not in ("postup", "postdown", "preup", "predown") else v.strip()
        if cur is None:
            errors.append("line " + str(no) + ": key outside section")
            continue
        cur.setdefault(k, []).append((no, v))
    return {"interface": iface, "peers": peers, "errors": errors}

def looks_like_wireguard(text: str) -> bool:
    return bool(re.search(r"^\s*\[Interface\]\s*$", text, re.M | re.I)) and \
        bool(re.search(r"^\s*(PrivateKey|PublicKey|ListenPort|AllowedIPs)\s*=", text, re.M | re.I))

def _wg_get(sec: Dict[str, Any], k: str) -> Tuple[int, str]:
    v = sec.get(k)
    return v[-1] if v else (0, "")

def _wg_list(sec: Dict[str, Any], k: str) -> List[str]:
    out: List[str] = []
    for _, v in sec.get(k, []):
        out.extend(x.strip() for x in v.split(",") if x.strip())
    return out

def _nets(items: List[str]) -> List[Any]:
    nets: List[Any] = []
    for s in items:
        try:
            nets.append(ipaddress.ip_network(s, strict=False))
        except ValueError:
            pass
    return nets

_DANGEROUS_HOOK = re.compile(
    r"(curl\s|wget\s|\bnc\s|ncat\s|socat\s|bash\s+-c|sh\s+-c|base64\s+-d|python[0-9.]*\s+-c|"
    r"perl\s+-e|/dev/tcp/|chmod\s+[0-7]*7[0-7]*\s|chmod\s+\+s|\|\s*(ba)?sh\b|mkfifo|"
    r"crontab|authorized_keys|useradd|passwd\s|iptables\s+-F|nft\s+flush\s+ruleset)", re.I)

def wg_role(parsed: Dict[str, Any]) -> str:
    iface = parsed["interface"]
    peers = parsed["peers"]
    has_listen = bool(_wg_get(iface, "listenport")[1])
    endpoints = sum(1 for p in peers if _wg_get(p, "endpoint")[1])
    if has_listen and (len(peers) > 1 or endpoints == 0):
        return "server"
    if endpoints and not has_listen:
        return "client"
    if endpoints and len(peers) == 1:
        return "client"
    return "peer"

def analyze_wireguard(path: Path, text: str, meta: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    P = str(path)
    parsed = parse_wireguard(text)
    iface, peers = parsed["interface"], parsed["peers"]
    F: List[Dict[str, Any]] = []
    role = wg_role(parsed)
    info_d: Dict[str, Any] = {"role": role, "peers": len(peers), "public_key": "-",
                              "derived_pubkeys": [], "peer_pubkeys": []}
    for e in parsed["errors"][:5]:
        F.append(finding("GEN-001", P, 0, e, "Unparseable line in WireGuard config.", "info"))

    # ── interface private key ──────────────────────────────────
    ln, priv = _wg_get(iface, "privatekey")
    own_pub = None
    if priv:
        raw = wg_decode_key(priv)
        if raw is None:
            F.append(finding("WG-009", P, ln, "PrivateKey " + mask_secret(priv)))
        else:
            weak = wg_key_weak(raw)
            if weak:
                F.append(finding("WG-013", P, ln, "PrivateKey " + mask_secret(priv) + " — " + weak))
            if CONFIG.get("derive_wg_keys", True):
                own_pub = wg_pubkey(priv)
                info_d["public_key"] = own_pub or "-"
                if own_pub:
                    info_d["derived_pubkeys"].append(own_pub)
        if CONFIG.get("check_perms", True) and meta.get("exists"):
            if meta.get("world_readable"):
                F.append(finding("WG-003", P, ln, "mode " + meta["mode"] + " (world-readable)"))
            elif meta.get("group_readable"):
                F.append(finding("WG-003", P, ln, "mode " + meta["mode"] + " (group-readable)",
                                 "Members of the file's group can read the private key.", "high"))
    else:
        pkf = _wg_get(iface, "privatekeyfile")[1] or _wg_get(iface, "postup")[1]
        m = re.search(r"wg\s+set\s+%i\s+private-key\s+(\S+)", pkf or "")
        ref = pkf if _wg_get(iface, "privatekeyfile")[1] else (m.group(1) if m else "")
        if ref:
            _check_ref_perm(path, ref, F, P, 0)
    if CONFIG.get("check_perms", True) and meta.get("exists"):
        if meta.get("world_writable") or meta.get("group_writable"):
            F.append(finding("WG-018", P, 0, "mode " + meta["mode"]))
        if meta.get("uid", 0) != 0 and str(path).startswith("/etc/"):
            F.append(finding("WG-016", P, 0, "owner " + str(meta.get("owner"))))

    # ── interface options ──────────────────────────────────────
    lp_ln, lp = _wg_get(iface, "listenport")
    if lp == "51820":
        F.append(finding("WG-006", P, lp_ln, "ListenPort = 51820"))
    sc_ln, sc = _wg_get(iface, "saveconfig")
    if sc.lower() == "true":
        F.append(finding("WG-011", P, sc_ln, "SaveConfig = true"))
    hooks: List[str] = []
    for hk in ("preup", "postup", "predown", "postdown"):
        for n, v in iface.get(hk, []):
            hooks.append(hk)
            disp = v if len(v) <= 90 else v[:87] + "..."
            if _DANGEROUS_HOOK.search(v):
                F.append(finding("WG-005", P, n, hk + " = " + disp))
            else:
                F.append(finding("WG-004", P, n, hk + " = " + disp,
                                 severity="medium" if (meta.get("world_writable") or meta.get("group_writable")) else "low"))
    info_d["hooks"] = hooks

    # ── peers ──────────────────────────────────────────────────
    seen_pub: Dict[str, int] = {}
    seen_psk: Dict[str, int] = {}
    all_nets: List[Tuple[int, Any]] = []
    full_tunnel = False
    for idx, p in enumerate(peers, 1):
        pln = p.get("_line", 0)
        pk_ln, pub = _wg_get(p, "publickey")
        label = "peer #" + str(idx)
        if not pub:
            F.append(finding("WG-009", P, pln, label + " has no PublicKey"))
        else:
            if wg_decode_key(pub) is None:
                F.append(finding("WG-009", P, pk_ln, label + " PublicKey " + pub[:12] + "…"))
            info_d["peer_pubkeys"].append(pub)
            if pub in seen_pub:
                F.append(finding("WG-007", P, pk_ln, label + " duplicates peer at line " + str(seen_pub[pub])
                                 + " (" + pub[:10] + "…)"))
            else:
                seen_pub[pub] = pk_ln
            if own_pub and pub == own_pub:
                F.append(finding("WG-008", P, pk_ln, label + " PublicKey == interface key"))
        psk_ln, psk = _wg_get(p, "presharedkey")
        if not psk:
            F.append(finding("WG-002", P, pln, label + " (" + (pub[:10] + "…" if pub else "no key") + ")"))
        else:
            if wg_decode_key(psk) is None:
                F.append(finding("WG-009", P, psk_ln, label + " PresharedKey " + mask_secret(psk)))
            if psk in seen_psk:
                F.append(finding("WG-015", P, psk_ln, label + " reuses PSK from line " + str(seen_psk[psk])))
            else:
                seen_psk[psk] = psk_ln
            if CONFIG.get("check_perms", True) and meta.get("world_readable") and not priv:
                F.append(finding("WG-003", P, psk_ln, "PresharedKey in mode " + meta["mode"] + " file",
                                 "PresharedKey readable by any local user.", "high"))
        aips = _wg_list(p, "allowedips")
        a_ln = _wg_get(p, "allowedips")[0] or pln
        if not aips:
            F.append(finding("WG-014", P, pln, label))
            continue
        nets = _nets(aips)
        bad = [x for x in aips if x not in [str(n) for n in nets] and not _net_ok(x)]
        for b in bad:
            F.append(finding("WG-009", P, a_ln, label + " AllowedIPs '" + b + "' invalid",
                             "AllowedIPs entry is not a valid CIDR.", "low"))
        wide = [str(n) for n in nets if n.prefixlen == 0]
        if wide:
            full_tunnel = True
            if role == "server":
                F.append(finding("WG-001", P, a_ln, label + " AllowedIPs = " + ", ".join(wide)))
        elif role == "server":
            broad = [str(n) for n in nets if (n.version == 4 and n.prefixlen < 16) or (n.version == 6 and n.prefixlen < 48)]
            if broad:
                F.append(finding("WG-001", P, a_ln, label + " AllowedIPs = " + ", ".join(broad),
                                 "Very broad AllowedIPs on a server peer lets it claim large address ranges.",
                                 "medium"))
        for n in nets:
            if n.prefixlen == 0:
                continue
            for oln, o in all_nets:
                if n.version == o.version and n.overlaps(o) and oln != idx:
                    F.append(finding("WG-010", P, a_ln, label + " " + str(n) + " overlaps peer #" + str(oln) + " " + str(o)))
                    break
            all_nets.append((idx, n))
    if role != "server" and full_tunnel and not _wg_get(iface, "dns")[1]:
        F.append(finding("WG-012", P, 0, "AllowedIPs 0.0.0.0/0 without DNS ="))
    info_d["full_tunnel"] = full_tunnel
    info_d["address"] = ", ".join(_wg_list(iface, "address")) or "-"
    info_d["listen_port"] = lp or "-"
    return F, info_d

def _net_ok(x: str) -> bool:
    try:
        ipaddress.ip_network(x, strict=False)
        return True
    except ValueError:
        return False
