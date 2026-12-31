

from __future__ import annotations
from .compare import DIFF_FORMATS, compare_reports, read_report, render_diff
from .recognise import why_unknown
from .accepted import load_accepted
from .accepted import apply_accepted
from .deps import Any, Dict, Optional, Path, hashlib, re, time
from .audit import audit_file, build_report, detect_tech, grade_color
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .constants import __author__, __version__, __website__
from .discovery import audit_paths, discover
from .finding_model import SEVERITIES, TECHS, _SEV_PENALTY, sev_label
from .fs_helpers import read_text
from .masking import mask_text
from .render import render_report, render_summary, score_bar
from .rules import RULES
from .save import offer_export, offer_save
from .templates import TEMPLATES
from .ui import C, ask, color, confirm, err, hint, info, ok, print_header, section, table, warn, wrap_print
from .x25519 import wg_decode_key, wg_key_weak, wg_pubkey

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════

_LAST: Dict[str, Any] = {"report": None}

def _remember(rep: Dict[str, Any]) -> None:
    _LAST["report"] = rep

def _ask_path(prompt: str) -> Optional[Path]:
    p = ask(prompt).strip().strip("'\"")
    if not p:
        err("No path entered.")
        return None
    fp = Path(p).expanduser()
    if not fp.exists():
        err("Not found: " + str(fp))
        return None
    return fp

def _without_accepted(rep: Dict[str, Any]) -> Dict[str, Any]:
    """Leave out what the list of the settings accepts."""
    if CONFIG.get("accept_file"):
        try:
            rep = apply_accepted(rep, load_accepted(CONFIG["accept_file"]))
        except (OSError, ValueError) as e:
            err("Accepted list not used: " + str(e))
    return dict(rep, min_severity=CONFIG.get("min_severity", "info"))


def _show(rep: Dict[str, Any], label: str) -> None:
    if not rep["summary"]["audited"] or all(why_unknown(Path(t["file"])) for t in rep["targets"]):
        err("Not graded: no VPN setting in it.")
        return
    rep = _without_accepted(rep)
    render_report(rep, CONFIG.get("min_severity", "info"))
    _remember(rep)
    offer_export(rep, label)

def module_scan() -> None:
    print_header("System Sweep — discover & audit VPN configs")
    root = ask("Root directory", CONFIG.get("scan_root", "/"))
    deep = confirm("Deep walk (whole tree, slower)?", False)
    info("Discovering configuration files under " + root + " ...")
    t0 = time.time()
    items = discover(root, deep=deep)
    if not items:
        warn("No OpenVPN / WireGuard / IPsec configuration files found.")
        hint("Try a deep walk or point at a directory containing configs.")
        return
    ok(str(len(items)) + " candidate file(s) found in " + str(round(time.time() - t0, 2)) + "s")
    for p, t in items[:40]:
        tname = TECHS.get(t or "", "?").split(" ")[0]
        print("  │ " + color(tname.ljust(10), C.CYAN) + " " + str(p))
    rep = audit_paths(items, scope=root, show_progress=True)
    _show(rep, "scan")

def module_single(tech: Optional[str], title: str) -> None:
    print_header(title)
    fp = _ask_path("Configuration file path")
    if not fp:
        return
    if fp.is_dir():
        rep = audit_paths(discover(str(fp), deep=True), scope=str(fp), show_progress=True)
    else:
        rep = build_report([audit_file(fp, tech)], scope=str(fp))
    _show(rep, re.sub(r"[^A-Za-z0-9._-]", "_", fp.name)[:40])

def module_view_masked() -> None:
    print_header("Masked Config Viewer")
    fp = _ask_path("Configuration file path")
    if not fp or fp.is_dir():
        return
    text = read_text(fp)
    if text is None:
        err("Cannot read file (binary, too large or permission denied).")
        return
    tech = detect_tech(fp, text) or "unknown"
    info("Detected: " + TECHS.get(tech, tech) + "  ·  secrets are masked below")
    print()
    for i, ln in enumerate(mask_text(text).splitlines(), 1):
        print(f"  {color(str(i).rjust(4), C.DIM)} │ {ln}")

def module_rules() -> None:
    print_header("Rule Catalogue")
    tech = ask("Filter tech (openvpn / wireguard / ipsec / all)", "all").lower()
    rows = []
    for rid, r in RULES.items():
        if tech != "all" and r["tech"] != tech:
            continue
        rows.append([rid, sev_label(r["severity"]), r["cwe"], r["mitre"], r["title"]])
    table(["Rule", "Severity", "CWE", "ATT&CK", "Title"], rows, max_col=58)
    print()
    info(str(len(rows)) + " rule(s)")
    rid = ask("Show details for rule (blank = skip)").upper()
    if rid in RULES:
        r = RULES[rid]
        section(rid + " — " + r["title"])
        wrap_print(r["desc"], 4, C.WHITE)
        print()
        wrap_print("Fix: " + r["fix"], 4, C.GREEN)
        wrap_print(r["cwe"] + " · MITRE ATT&CK " + r["mitre"], 4, C.BLUE)

def module_wgkey() -> None:
    print_header("WireGuard Key Inspector")
    info("Derives the public key from a private key (pure-python X25519, offline).")
    info("Input is not echoed back; nothing is stored.")
    try:
        import getpass
        k = getpass.getpass(color("  [»] PrivateKey (base64): ", C.CYAN)).strip()
    except (EOFError, KeyboardInterrupt):
        return
    raw = wg_decode_key(k)
    if raw is None:
        err("Not a valid WireGuard key (expect 44 base64 chars / 32 bytes).")
        return
    weak = wg_key_weak(raw)
    if weak:
        err("Weak key: " + weak)
    clamped = (raw[0] & 7) == 0 and (raw[31] & 128) == 0 and (raw[31] & 64) == 64
    ok("Key format valid  (" + ("clamped" if clamped else "unclamped — clamping applied by wg") + ")")
    ok("PublicKey : " + color(wg_pubkey(k) or "?", C.CYAN))
    hint("Fingerprint (sha256/8): " + hashlib.sha256(raw).hexdigest()[:16] + " — safe to share")

def module_templates() -> None:
    print_header("Hardened Reference Templates")
    for k, (name, _) in TEMPLATES.items():
        print(f"  {color('[' + k + ']', C.GREEN)}  {name}")
    ch = ask("Template", "1")
    if ch not in TEMPLATES:
        err("Invalid choice."); return
    name, body = TEMPLATES[ch]
    section(name)
    for ln in body.splitlines():
        print("  │ " + color(ln, C.WHITE if not ln.startswith("#") else C.DIM))
    fname = {"1": "server.conf", "2": "client.ovpn", "3": "wg0.conf", "4": "swanctl.conf",
             "5": "ipsec.conf"}[ch]
    offer_save(body, "hardened-" + fname)

def module_export_last() -> None:
    print_header("Export Last Report")
    rep = _LAST.get("report")
    if not rep:
        warn("No report in this session yet — run an audit first.")
        return
    render_summary(rep)
    offer_export(rep, "last")

def module_compare() -> None:
    print_header("Compare Two Configs")
    a = _ask_path("First (baseline) file")
    if not a:
        return
    b = _ask_path("Second (candidate) file")
    if not b:
        return
    ra, rb = audit_file(a), audit_file(b)
    ka = {(f["rule"], f["evidence"]) for f in ra["findings"]}
    kb = {(f["rule"], f["evidence"]) for f in rb["findings"]}
    section("Score")
    print(f"  │ {a.name:<30} {score_bar(ra['score'])} {ra['score']:>3}  {color(ra['grade'], grade_color(ra['grade']))}")
    print(f"  │ {b.name:<30} {score_bar(rb['score'])} {rb['score']:>3}  {color(rb['grade'], grade_color(rb['grade']))}")
    section("Fixed in candidate")
    fixed = [f for f in ra["findings"] if (f["rule"], f["evidence"]) not in kb]
    for f in fixed:
        print(f"  │ {color('−', C.GREEN)} {sev_label(f['severity'])} {f['rule']} {f['title']}")
    if not fixed:
        print("  │ " + color("(none)", C.DIM))
    section("New in candidate")
    new = [f for f in rb["findings"] if (f["rule"], f["evidence"]) not in ka]
    for f in new:
        print(f"  │ {color('+', C.RED)} {sev_label(f['severity'])} {f['rule']} {f['title']}")
    if not new:
        print("  │ " + color("(none)", C.DIM))

def module_compare_reports() -> None:
    print_header("Compare two reports")
    info("Two JSON reports of OVpnAudit; a line that only moved is no difference.")
    old = ask("Older report")
    new = ask("Newer report") if old else ""
    if not new:
        err("No path entered.")
        return
    try:
        diff = compare_reports(read_report(old), read_report(new))
    except (OSError, ValueError) as e:
        err(str(e))
        return
    render_diff(diff)
    offer_save(DIFF_FORMATS["html"](diff), "ovpnaudit-comparison.html")


def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<16} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "check_perms" and not CONFIG[k]:
                warn("Permission checks disabled — key exposure findings will be skipped.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, int):
                    nv: Any = int(v)
                    if k == "psk_min_length" and not 8 <= nv <= 128:
                        raise ValueError("psk_min_length must be 8–128")
                    if k == "max_file_kb" and not 1 <= nv <= 65536:
                        raise ValueError("max_file_kb must be 1–65536")
                elif k == "min_severity":
                    if v.lower() not in SEVERITIES[:-1]:
                        raise ValueError("one of " + ", ".join(SEVERITIES[:-1]))
                    nv = v.lower()
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OVpnAudit")
    print()
    info(f"Version : {__version__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    print()
    section("Coverage")
    for t in ("openvpn", "wireguard", "ipsec", "generic"):
        n = sum(1 for r in RULES.values() if r["tech"] == t)
        print(f"  │ {TECHS[t]:<32} {color('■' * n, C.CYAN)} {n}")
    section("Scoring")
    for s in SEVERITIES[:-1]:
        print(f"  │ {sev_label(s)} −{_SEV_PENALTY[s]} pts (diminishing per repeated rule)")
    print()
    hint("Critical findings cap the grade at E; ≥3 high findings cap it at D.")
    hint("OVpnAudit is strictly read-only and never prints key material.")
    hint("Audit only systems you own or are authorized to assess.")
