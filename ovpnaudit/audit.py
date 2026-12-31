

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, Tuple, os, re
from .constants import __author__, __version__, __website__
from .finding_model import SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .fs_helpers import file_meta, read_text, sha256_text
from .ipsec_checks import analyze_ipsec
from .ipsec_parser import looks_like_ipsec, looks_like_secrets, looks_like_swanctl
from .openvpn_checks import analyze_openvpn
from .openvpn_parser import looks_like_openvpn
from .rules import finding
from .ui import C, stamp
from .wireguard import analyze_wireguard, looks_like_wireguard

# ═══════════════════════════════════════════════════════════════
# AUDIT ENGINE
# ═══════════════════════════════════════════════════════════════

ANALYZERS = {
    "openvpn":   analyze_openvpn,
    "wireguard": analyze_wireguard,
    "ipsec":     analyze_ipsec,
}

def detect_tech(path: Path, text: str) -> Optional[str]:
    """Identify which VPN technology a file belongs to (content first, name second)."""
    name = path.name.lower()
    if looks_like_wireguard(text):
        return "wireguard"
    if looks_like_swanctl(text) or looks_like_ipsec(text):
        return "ipsec"
    if name.endswith(".secrets") and looks_like_secrets(text):
        return "ipsec"
    if name.endswith(".ovpn") or looks_like_openvpn(text):
        return "openvpn"
    if re.match(r"^wg\d*.*\.conf$", name) and "[peer]" in text.lower():
        return "wireguard"
    if name in ("ipsec.conf", "swanctl.conf", "ipsec.secrets"):
        return "ipsec"
    return None

def audit_file(path: Path, tech: Optional[str] = None) -> Dict[str, Any]:
    """Audit a single configuration file and return a target result."""
    p = Path(path).expanduser()
    res: Dict[str, Any] = {"file": str(p), "tech": tech or "unknown", "findings": [],
                           "meta": {}, "info": {}, "score": 100, "grade": "A+",
                           "sha256": "", "error": ""}
    meta = file_meta(p)
    res["meta"] = {k: v for k, v in meta.items() if k not in ("mode_int",)}
    if not meta.get("exists"):
        res["error"] = meta.get("error", "not found")
        res["findings"].append(finding("GEN-001", str(p), 0, res["error"], "File not readable.", "info"))
        return finalize_target(res)
    if p.is_dir():
        res["error"] = "is a directory"
        return finalize_target(res)
    text = read_text(p)
    if text is None:
        res["error"] = "unreadable, binary or larger than max_file_kb"
        res["findings"].append(finding("GEN-001", str(p), 0, res["error"]))
        return finalize_target(res)
    res["sha256"] = sha256_text(text)
    t = tech or detect_tech(p, text)
    if t not in ANALYZERS:
        res["error"] = "unrecognised configuration format"
        res["findings"].append(finding("GEN-001", str(p), 0, "format not detected"))
        return finalize_target(res)
    res["tech"] = t
    try:
        F, i = ANALYZERS[t](p, text, meta)
    except Exception as e:  # analyser bug must never kill a sweep
        res["error"] = "analyser error: " + str(e)
        F, i = [finding("GEN-001", str(p), 0, "analyser error: " + str(e))], {}
    res["findings"] = dedupe(F)
    res["info"] = i
    return finalize_target(res)

def dedupe(F: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen = set()
    out: List[Dict[str, Any]] = []
    for f in F:
        k = (f["rule"], f["file"], f["line"], f["evidence"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    out.sort(key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["line"], f["rule"]))
    return out

def _letter(score: float) -> str:
    for thr, g in ((97, "A+"), (90, "A"), (80, "B"), (70, "C"), (60, "D"), (45, "E")):
        if score >= thr:
            return g
    return "F"

def grade_color(g: str) -> str:
    return {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.CYAN, "C": C.YELLOW,
            "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}.get(g, C.WHITE)

def compute_score(F: List[Dict[str, Any]]) -> Tuple[int, str]:
    pen = 0
    per_rule: Dict[str, int] = {}
    for f in F:
        # diminishing returns for the same rule repeated many times
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        pen += int(_SEV_PENALTY.get(f["severity"], 0) / (1 + n))
    score = max(0, 100 - pen)
    g = _letter(score)
    crit = sum(1 for f in F if f["severity"] == "critical")
    high = sum(1 for f in F if f["severity"] == "high")
    if crit and g not in ("E", "F"):
        g = "E"
    elif high >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    return score, g

def finalize_target(res: Dict[str, Any]) -> Dict[str, Any]:
    res["score"], res["grade"] = compute_score(res["findings"])
    res["counts"] = {s: sum(1 for f in res["findings"] if f["severity"] == s) for s in SEVERITIES[:-1]}
    return res

def cross_checks(targets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Correlate findings across files (WireGuard key reuse, duplicate peers)."""
    F: List[Dict[str, Any]] = []
    own: Dict[str, List[str]] = {}
    for t in targets:
        if t["tech"] != "wireguard":
            continue
        for pk in t.get("info", {}).get("derived_pubkeys", []):
            own.setdefault(pk, []).append(t["file"])
    for pk, files in own.items():
        if len(files) > 1:
            for fpath in files:
                F.append(finding("WG-017", fpath, 0, "pubkey " + pk[:12] + "… also in " +
                                 ", ".join(Path(x).name for x in files if x != fpath)))
    # duplicate peer key appearing as peer in two different server configs is normal (mesh),
    # but the same peer key on two different *server* interfaces of one host is suspicious
    host_servers: Dict[str, List[str]] = {}
    for t in targets:
        if t["tech"] == "wireguard" and t.get("info", {}).get("role") == "server":
            for pk in set(t["info"].get("peer_pubkeys", [])):
                host_servers.setdefault(pk, []).append(t["file"])
    for pk, files in host_servers.items():
        if len(set(files)) > 1:
            F.append(finding("WG-007", files[0], 0, "peer " + pk[:12] + "… registered on servers " +
                             ", ".join(Path(x).name for x in sorted(set(files)))),
                     )
    return F

def summarise(targets: List[Dict[str, Any]]) -> Dict[str, Any]:
    allf = [f for t in targets for f in t["findings"]]
    counts = {s: sum(1 for f in allf if f["severity"] == s) for s in SEVERITIES[:-1]}
    scored = [t for t in targets if t["tech"] in ANALYZERS]
    overall = int(sum(t["score"] for t in scored) / len(scored)) if scored else 100
    worst = min((t["score"] for t in scored), default=100)
    g = _letter(min(overall, worst + 15))
    if counts["critical"] and g not in ("E", "F"):
        g = "E"
    return {"files": len(targets), "audited": len(scored), "findings": len(allf),
            "counts": counts, "score": overall, "grade": g,
            "by_tech": {k: sum(1 for t in targets if t["tech"] == k) for k in ANALYZERS}}

def build_report(targets: List[Dict[str, Any]], scope: str = "") -> Dict[str, Any]:
    extra = cross_checks(targets)
    if extra:
        by_file: Dict[str, List[Dict[str, Any]]] = {}
        for f in extra:
            by_file.setdefault(f["file"], []).append(f)
        for t in targets:
            if t["file"] in by_file:
                t["findings"] = dedupe(t["findings"] + by_file[t["file"]])
                finalize_target(t)
    return {
        "tool": "OVpnAudit", "version": __version__, "author": __author__,
        "website": __website__, "generated": stamp(), "generated_utc": stamp(utc=True),
        "host": os.uname().nodename if hasattr(os, "uname") else "",
        "scope": scope, "targets": targets,
        "summary": summarise(targets),
    }

def filter_report(rep: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    """Return a shallow copy with findings below min_sev removed (score unchanged)."""
    if min_sev in ("info", "pass", ""):
        return rep
    out = dict(rep)
    out["targets"] = []
    for t in rep["targets"]:
        t2 = dict(t)
        t2["findings"] = [f for f in t["findings"] if sev_at_least(f["severity"], min_sev)]
        out["targets"].append(t2)
    out["filtered_min_severity"] = min_sev
    return out

def worst_severity(rep: Dict[str, Any]) -> str:
    best = "pass"
    for t in rep["targets"]:
        for f in t["findings"]:
            if _SEV_RANK[f["severity"]] > _SEV_RANK[best]:
                best = f["severity"]
    return best
