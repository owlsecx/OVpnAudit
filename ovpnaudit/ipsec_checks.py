

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, Tuple, base64, re
from .config import CONFIG
from .crypto_vocab import _TRIVIAL_PSKS, classify_tokens, proposals_have_dh, psk_strength, split_proposals
from .ipsec_parser import looks_like_ipsec, looks_like_secrets, looks_like_swanctl, parse_ipsec_conf, parse_ipsec_secrets, parse_swanctl
from .masking import mask_secret
from .rules import finding

# ═══════════════════════════════════════════════════════════════
# IPSEC ANALYZER
# ═══════════════════════════════════════════════════════════════

def _proposal_findings(P: str, ln: int, label: str, value: str, F: List[Dict[str, Any]],
                       want_dh: bool) -> None:
    props = split_proposals(value)
    seen = set()
    for p in props:
        cl = classify_tokens(p)
        for t, sev in cl["enc"]:
            if ("enc", t) not in seen:
                seen.add(("enc", t))
                F.append(finding("IPSEC-002", P, ln, label + "=" + value + "  [" + t + "]", severity=sev))
        for t, sev in cl["integ"]:
            if ("integ", t) not in seen:
                seen.add(("integ", t))
                F.append(finding("IPSEC-003", P, ln, label + "=" + value + "  [" + t + "]", severity=sev))
        for t, sev in cl["dh"]:
            if ("dh", t) not in seen:
                seen.add(("dh", t))
                F.append(finding("IPSEC-004", P, ln, label + "=" + value + "  [" + t + "]", severity=sev))
    if want_dh and props and not proposals_have_dh(props):
        F.append(finding("IPSEC-009", P, ln, label + "=" + value + " (no DH group)"))

def _psk_findings(P: str, ln: int, label: str, psk: str, F: List[Dict[str, Any]]) -> None:
    v = psk
    if v.startswith("0x"):
        n = (len(v) - 2) // 2
    elif v.startswith("0s"):
        try:
            n = len(base64.b64decode(v[2:] + "=" * (-len(v[2:]) % 4)))
        except ValueError:
            n = len(v)
    else:
        n = len(v)
    minlen = int(CONFIG.get("psk_min_length", 20))
    if v.lower() in _TRIVIAL_PSKS or re.fullmatch(r"(.)\1*", v or "x"):
        F.append(finding("IPSEC-016", P, ln, label + " PSK " + mask_secret(v)))
    elif n < minlen:
        _, bits = psk_strength(v)
        F.append(finding("IPSEC-005", P, ln, label + " PSK " + mask_secret(v) + ", ~" + str(bits) + " bits",
                         severity="high" if n < 12 else "medium"))

def _lifetime_secs(v: str) -> Optional[int]:
    m = re.fullmatch(r"\s*(\d+)\s*([smhd]?)\s*", v or "")
    if not m:
        return None
    mult = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]
    return int(m.group(1)) * mult

def analyze_ipsec_conf(path: Path, text: str, meta: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    P = str(path)
    p = parse_ipsec_conf(text)
    F: List[Dict[str, Any]] = []
    setup, conns = p["setup"], p["conns"]
    libreswan = any(k in setup for k in ("protostack", "plutodebug", "logfile", "virtual-private", "virtual_private")) \
        or any(("ikev2" in c or "aggrmode" in c or "phase2alg" in c) for c in conns.values())
    info_d: Dict[str, Any] = {"flavour": "libreswan" if libreswan else "strongSwan", "conns": sorted(conns)}
    if setup.get("uniqueids", (0, ""))[1].lower() == "no":
        F.append(finding("IPSEC-011", P, setup["uniqueids"][0], "uniqueids=no"))
    for name, c in conns.items():
        def g(k: str) -> Tuple[int, str]:
            return c.get(k, (0, ""))
        if g("auto")[1].lower() == "ignore":
            continue
        tag = "conn " + name
        # aggressive mode
        for k in ("aggressive", "aggrmode"):
            if g(k)[1].lower() in ("yes", "true"):
                F.append(finding("IPSEC-001", P, g(k)[0], tag + ": " + k + "=" + g(k)[1]))
        # IKE version
        kx = g("keyexchange")[1].lower()
        ikev2 = g("ikev2")[1].lower()
        ikev1 = kx in ("ikev1", "ike") and kx != ""
        if kx == "ikev1" or ikev2 in ("no", "never") or g("ikev1-policy")[1].lower() == "accept":
            ln = g("keyexchange")[0] or g("ikev2")[0]
            F.append(finding("IPSEC-007", P, ln, tag + ": " + ("keyexchange=" + kx if kx else "ikev2=" + ikev2)))
            ikev1 = True
        elif kx == "ike":
            F.append(finding("IPSEC-007", P, g("keyexchange")[0], tag + ": keyexchange=ike (v1 allowed)",
                             severity="low"))
        # proposals
        ike_ln, ike = g("ike")
        esp_ln, esp = g("esp")
        if not esp:
            esp_ln, esp = g("phase2alg")
        if not esp:
            esp_ln, esp = g("ah")
        if ike:
            _proposal_findings(P, ike_ln, tag + ": ike", ike, F, want_dh=False)
            if not libreswan and not ike.strip().endswith("!"):
                F.append(finding("IPSEC-008", P, ike_ln, tag + ": ike=" + ike + " (no strict '!')",
                                 "Without '!', strongSwan appends its default proposals.", "info"))
        else:
            F.append(finding("IPSEC-008", P, 0, tag + ": no ike= proposal"))
        if esp:
            pfs = g("pfs")[1].lower()
            _proposal_findings(P, esp_ln, tag + ": esp", esp, F, want_dh=(not libreswan and pfs != "yes"))
        else:
            F.append(finding("IPSEC-008", P, 0, tag + ": no esp= proposal"))
        if g("pfs")[1].lower() == "no":
            F.append(finding("IPSEC-009", P, g("pfs")[0], tag + ": pfs=no"))
        # authentication
        authby = g("authby")[1].lower()
        la, ra = g("leftauth")[1].lower(), g("rightauth")[1].lower()
        uses_psk = authby in ("secret", "psk", "xauthpsk") or "psk" in (la, ra)
        if uses_psk:
            F.append(finding("IPSEC-006", P, g("authby")[0] or g("leftauth")[0], tag + ": authby=" + (authby or la)))
        if authby in ("xauthpsk",) or (("xauth" in g("rightauth2")[1].lower() or g("leftxauthserver")[1] == "yes"
                                        or g("xauth")[1]) and uses_psk):
            F.append(finding("IPSEC-014", P, g("authby")[0], tag + ": XAUTH + PSK"))
        if authby == "never":
            pass
        # peer scope
        right = g("right")[1]
        rsub = g("rightsubnet")[1]
        if right in ("%any", "%any6", "0.0.0.0") and rsub in ("0.0.0.0/0", "::/0") and uses_psk:
            F.append(finding("IPSEC-015", P, g("right")[0], tag + ": right=" + right + " rightsubnet=" + rsub))
        # DPD / lifetimes
        dpd = g("dpdaction")[1].lower()
        if dpd in ("none", "") and g("dpddelay")[1] == "" and conns and right in ("%any", "%any6"):
            F.append(finding("IPSEC-012", P, g("dpdaction")[0], tag + ": dpdaction=" + (dpd or "none (default)")))
        for k, lim in (("ikelifetime", 86400), ("ike_lifetime", 86400), ("lifetime", 28800),
                       ("keylife", 28800), ("salifetime", 28800)):
            v = g(k)[1]
            secs = _lifetime_secs(v)
            if secs and secs > lim:
                F.append(finding("IPSEC-013", P, g(k)[0], tag + ": " + k + "=" + v))
        if ikev1 and uses_psk and not any(g(k)[1].lower() in ("yes", "true") for k in ("aggressive", "aggrmode")):
            pass
    info_d["ikev1_conns"] = [n for n, c in conns.items() if c.get("keyexchange", (0, ""))[1].lower() == "ikev1"]
    return F, info_d

def analyze_swanctl(path: Path, text: str, meta: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    P = str(path)
    s = parse_swanctl(text)
    flat = s["flat"]
    F: List[Dict[str, Any]] = []
    for e in s["errors"][:5]:
        F.append(finding("GEN-001", P, 0, e, "swanctl.conf syntax problem.", "low"))
    conns = sorted({k.split(".")[1] for k in flat if k.startswith("connections.") and k.count(".") >= 2})
    info_d: Dict[str, Any] = {"flavour": "strongSwan (swanctl)", "conns": conns}
    for name in conns:
        pre = "connections." + name + "."
        def g(k: str) -> Tuple[int, str]:
            return flat.get(pre + k, (0, ""))
        tag = "conn " + name
        if g("aggressive")[1].lower() in ("yes", "true"):
            F.append(finding("IPSEC-001", P, g("aggressive")[0], tag + ": aggressive = " + g("aggressive")[1]))
        ver = g("version")[1]
        if ver in ("1", "0"):
            F.append(finding("IPSEC-007", P, g("version")[0], tag + ": version = " + ver,
                             severity="medium" if ver == "1" else "low"))
        pl, props = g("proposals")
        if props and props.lower() != "default":
            _proposal_findings(P, pl, tag + ": proposals", props, F, want_dh=False)
        elif not props:
            F.append(finding("IPSEC-008", P, 0, tag + ": no proposals (defaults)", severity="info"))
        auths = [(k, v) for k, v in flat.items() if k.startswith(pre) and re.search(r"\.(local|remote)[^.]*\.auth$", k)]
        uses_psk = any(v[1].lower() == "psk" for _, v in auths)
        if uses_psk:
            F.append(finding("IPSEC-006", P, auths[0][1][0], tag + ": auth = psk"))
        if any("xauth" in v[1].lower() for _, v in auths) and uses_psk:
            F.append(finding("IPSEC-014", P, auths[0][1][0], tag + ": XAUTH + PSK"))
        ra = g("remote_addrs")[1]
        children = sorted({k[len(pre):].split(".")[1] for k in flat if k.startswith(pre + "children.")})
        for ch in children:
            cp = "children." + ch + "."
            el, ep = g(cp + "esp_proposals")
            if not el:
                el, ep = g(cp + "ah_proposals")
            if ep and ep.lower() != "default":
                _proposal_findings(P, el, tag + "/" + ch + ": esp_proposals", ep, F, want_dh=True)
            elif not ep:
                F.append(finding("IPSEC-008", P, 0, tag + "/" + ch + ": no esp_proposals", severity="info"))
            rt = g(cp + "remote_ts")[1]
            if ra in ("", "%any", "0.0.0.0/0", "::/0") and rt in ("0.0.0.0/0", "::/0") and uses_psk:
                F.append(finding("IPSEC-015", P, g(cp + "remote_ts")[0], tag + "/" + ch + ": remote_ts = " + rt))
            for k, lim in (("life_time", 28800), ("rekey_time", 28800)):
                secs = _lifetime_secs(g(cp + k)[1])
                if secs and secs > lim:
                    F.append(finding("IPSEC-013", P, g(cp + k)[0], tag + "/" + ch + ": " + k + " = " + g(cp + k)[1]))
        rk = _lifetime_secs(g("rekey_time")[1])
        if rk and rk > 86400:
            F.append(finding("IPSEC-013", P, g("rekey_time")[0], tag + ": rekey_time = " + g("rekey_time")[1]))
        if ra in ("", "%any") and not g("dpd_delay")[1] and conns:
            F.append(finding("IPSEC-012", P, 0, tag + ": no dpd_delay"))
        if g("unique")[1].lower() == "never":
            F.append(finding("IPSEC-011", P, g("unique")[0], tag + ": unique = never"))
    # secrets section
    secret_count = 0
    for k, (ln, v) in flat.items():
        if k.startswith("secrets.") and k.endswith(".secret"):
            sect = k.split(".")[1]
            secret_count += 1
            if sect.startswith(("ike", "psk")):
                _psk_findings(P, ln, sect, v, F)
    info_d["secrets"] = secret_count
    if secret_count and CONFIG.get("check_perms", True) and meta.get("exists"):
        if meta.get("world_readable") or meta.get("group_readable"):
            F.append(finding("IPSEC-010", P, 0, "mode " + meta["mode"] + " with " + str(secret_count) + " secret(s)",
                             severity="critical" if meta.get("world_readable") else "high"))
    return F, info_d

def analyze_ipsec_secrets(path: Path, text: str, meta: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    P = str(path)
    entries = parse_ipsec_secrets(text)
    F: List[Dict[str, Any]] = []
    for e in entries:
        if e["type"] in ("PSK", "XAUTH", "EAP", "NTLM"):
            label = e["type"] + (" [" + e["ids"] + "]" if e["ids"] else " [any]")
            if e["type"] == "PSK":
                _psk_findings(P, e["line"], label, e["value"], F)
                if not e["ids"] or e["ids"] in ("%any", "%any %any", "0.0.0.0 %any"):
                    F.append(finding("IPSEC-006", P, e["line"], label + " wildcard PSK",
                                     "A wildcard PSK is valid for every peer.", "medium"))
    if entries and CONFIG.get("check_perms", True) and meta.get("exists"):
        if meta.get("world_readable"):
            F.append(finding("IPSEC-010", P, 0, "mode " + meta["mode"]))
        elif meta.get("group_readable"):
            F.append(finding("IPSEC-010", P, 0, "mode " + meta["mode"] + " (group-readable)", severity="high"))
    return F, {"flavour": "ipsec.secrets", "entries": len(entries),
               "types": sorted({e["type"] for e in entries})}

def analyze_ipsec(path: Path, text: str, meta: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Dispatch to swanctl / ipsec.conf / ipsec.secrets analysers."""
    name = path.name.lower()
    if name.endswith(".secrets") or (looks_like_secrets(text) and not looks_like_ipsec(text) and not looks_like_swanctl(text)):
        return analyze_ipsec_secrets(path, text, meta)
    if "swanctl" in name or looks_like_swanctl(text):
        return analyze_swanctl(path, text, meta)
    F, i = analyze_ipsec_conf(path, text, meta)
    if looks_like_secrets(text):
        F2, _ = analyze_ipsec_secrets(path, text, meta)
        F.extend(F2)
    return F, i
