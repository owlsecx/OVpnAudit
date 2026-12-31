

from __future__ import annotations
from .accepted import accepted_text
from .deps import Any, Dict, List, Path
from .audit import grade_color
from .config import CONFIG
from .finding_model import TECHS, _SEV_COLOR, _SEV_RANK, sev_at_least, sev_label
from .masking import mask_line
from .ui import C, color, print_header, section, table

# ═══════════════════════════════════════════════════════════════
# TERMINAL RENDERING
# ═══════════════════════════════════════════════════════════════

def score_bar(score: float, width: int = 20) -> str:
    filled = int(width * max(0, min(score, 100)) / 100)
    clr = C.GREEN if score >= 80 else C.YELLOW if score >= 60 else C.RED
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)

def render_target(t: Dict[str, Any], min_sev: str = "info", verbose: bool = True) -> None:
    tech = TECHS.get(t["tech"], t["tech"])
    section(Path(t["file"]).name + "  " + color("(" + tech + ")", C.DIM))
    print(f"  │ {color('Path   ', C.DIM)} {color(t['file'], C.WHITE)}")
    m = t.get("meta", {})
    if m.get("exists"):
        perm = m.get("mode", "?")
        pclr = C.RED if m.get("world_readable") or m.get("world_writable") else C.GREEN
        print(f"  │ {color('Perms  ', C.DIM)} {color(perm, pclr)}  owner={m.get('owner', '?')}  size={m.get('size', 0)}  mtime={m.get('mtime', '')}")
    inf = t.get("info", {})
    if inf:
        keys = [k for k in ("role", "flavour", "cipher", "data_ciphers", "auth", "tls_version_min",
                            "control_channel", "peers", "address", "listen_port", "public_key",
                            "full_tunnel", "conns", "entries") if k in inf]
        for k in keys:
            v = inf[k]
            if isinstance(v, list):
                v = ", ".join(str(x) for x in v) or "-"
            print(f"  │ {color(k.replace('_', ' ')[:7].ljust(7), C.DIM)} {color(str(v)[:80], C.CYAN)}")
    if t.get("error"):
        print(f"  │ {color('Error  ', C.DIM)} {color(t['error'], C.ORANGE)}")
    print(f"  │ {color('Score  ', C.DIM)} {score_bar(t['score'])} {t['score']:>3}/100  "
          + color(t["grade"], grade_color(t["grade"])))
    F = [f for f in t["findings"] if sev_at_least(f["severity"], min_sev)]
    if not F:
        print(f"  └ {color('[✔] no findings at or above ' + min_sev, C.GREEN)}")
        return
    print("  │")
    for f in F:
        loc = ("L" + str(f["line"])) if f["line"] else "  -"
        print(f"  │ {sev_label(f['severity'])} {color(f['rule'], C.MAGENTA):<10} {color(loc.rjust(5), C.DIM)}  {color(f['title'], C.WHITE)}")
        if verbose:
            if CONFIG.get("show_evidence", True) and f["evidence"]:
                print("  │" + " " * 23 + color("› " + mask_line(f["evidence"])[:100], C.DIM))
            if CONFIG.get("show_fix", True):
                print("  │" + " " * 23 + color("fix: " + f["fix"][:110], C.GREEN))
            print("  │" + " " * 23 + color(f["cwe"] + "  ·  ATT&CK " + f["mitre"], C.BLUE))
    print("  └" + color("─" * 40, C.DIM))

def render_summary(rep: Dict[str, Any]) -> None:
    s = rep["summary"]
    print_header("OVpnAudit Summary")
    print()
    print(f"  {color('Scope     ', C.DIM)} {rep.get('scope') or '-'}")
    print(f"  {color('Files     ', C.DIM)} {s['files']} ({s['audited']} audited)  "
          + "  ".join(TECHS[k].split(' ')[0] + "=" + str(v) for k, v in s["by_tech"].items()))
    print(f"  {color('Findings  ', C.DIM)} " + "  ".join(
        color(k.upper() + " " + str(v), _SEV_COLOR[k]) for k, v in s["counts"].items()))
    print(f"  {color('Overall   ', C.DIM)} {score_bar(s['score'], 30)} {s['score']}/100  "
          + color(s["grade"], grade_color(s["grade"])))
    if rep["targets"]:
        print()
        rows = []
        for t in rep["targets"]:
            c = t.get("counts", {})
            rows.append([Path(t["file"]).name, TECHS.get(t["tech"], t["tech"]).split(" ")[0],
                         str(t.get("info", {}).get("role", "-")),
                         color(t["grade"], grade_color(t["grade"])), str(t["score"]),
                         color(str(c.get("critical", 0)), C.RED + C.BOLD), color(str(c.get("high", 0)), C.RED),
                         color(str(c.get("medium", 0)), C.ORANGE), str(c.get("low", 0))])
        table(["File", "Tech", "Role", "Grade", "Score", "C", "H", "M", "L"], rows, max_col=34)

def render_report(rep: Dict[str, Any], min_sev: str = "info", verbose: bool = True) -> None:
    for t in rep["targets"]:
        render_target(t, min_sev, verbose)
    render_summary(rep)
    top = top_actions(rep, 5)
    if top:
        section("Top Priority Fixes")
        for i, f in enumerate(top, 1):
            print(f"  │ {i}. {sev_label(f['severity'])} {f['title']}  {color('(' + Path(f['file']).name + ')', C.DIM)}")
            print("  │      " + color(f["fix"], C.GREEN))
    print(accepted_text(rep), end="")

def top_actions(rep: Dict[str, Any], n: int = 5) -> List[Dict[str, Any]]:
    seen = set()
    out: List[Dict[str, Any]] = []
    allf = sorted((f for t in rep["targets"] for f in t["findings"]),
                  key=lambda f: -_SEV_RANK.get(f["severity"], 0))
    for f in allf:
        if f["severity"] in ("info", "pass") or f["rule"] in seen:
            continue
        seen.add(f["rule"])
        out.append(f)
        if len(out) >= n:
            break
    return out
