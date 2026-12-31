

from __future__ import annotations
from .recognise import why_unknown
from .compare import show_diff
from .compare import read_report
from .compare import compare_reports
from .accepted import apply_accepted
from .accepted import load_accepted
from .ui import _strip_ansi
import io
import contextlib
from . import ui
from .deps import List, Optional, Path, Tuple, argparse, csv, io, json, sys
from .audit import filter_report, worst_severity
from .config import CONFIG
from .constants import __version__
from .demo import run_demo
from .discovery import audit_paths, discover
from .export import EXPORTERS, _md_esc
from .finding_model import SEVERITIES, sev_at_least
from .fs_helpers import read_text
from .masking import mask_text
from .render import render_report, render_summary
from .rules import RULES
from .templates import TEMPLATES

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════

_EPILOG = """examples:
  OVpnAudit --scan                                sweep / for VPN configs
  OVpnAudit --scan --root /mnt/image              offline image / chroot
  OVpnAudit --openvpn /etc/openvpn/server.conf
  OVpnAudit --wireguard /etc/wireguard/wg0.conf --min-severity medium
  OVpnAudit --ipsec /etc/ipsec.conf --ipsec /etc/ipsec.secrets
  OVpnAudit client.ovpn wg1.conf                  auto-detect files / dirs
  OVpnAudit --scan --sarif out.sarif --fail-on high
  OVpnAudit --list-rules --format md
  OVpnAudit /etc/openvpn -o report.html --accept accepted.json
  OVpnAudit /etc/openvpn --baseline old.json      what is new, what was resolved
  OVpnAudit --demo                                self-test (exit 3 on miss)

exit codes: 0 ok · 1 error · 2 --fail-on threshold hit · 3 demo missed a detection
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def rules_listing(fmt: str = "txt", tech: str = "all") -> str:
    items = [(k, r) for k, r in RULES.items() if tech in ("all", r["tech"])]
    if fmt == "json":
        return json.dumps({k: r for k, r in items}, indent=2, ensure_ascii=False)
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "tech", "severity", "cwe", "mitre", "title", "fix"])
        for k, r in items:
            w.writerow([k, r["tech"], r["severity"], r["cwe"], r["mitre"], r["title"], r["fix"]])
        return buf.getvalue()
    if fmt == "md":
        L = ["| Rule | Tech | Severity | CWE | ATT&CK | Title |", "|---|---|---|---|---|---|"]
        for k, r in items:
            L.append("| " + k + " | " + r["tech"] + " | " + r["severity"] + " | " + r["cwe"] + " | " +
                     r["mitre"] + " | " + _md_esc(r["title"]) + " |")
        return "\n".join(L)
    return "\n".join(k.ljust(10) + " " + r["severity"].upper().ljust(9) + r["cwe"].ljust(10) +
                     r["mitre"].ljust(11) + r["title"] for k, r in items)

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OVpnAudit", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OVpnAudit — offline OpenVPN / WireGuard / IPsec configuration auditor")
    parser.add_argument("paths", nargs="*", help="files or directories to audit (auto-detected)")
    parser.add_argument("--root", metavar="DIR", help="root for --scan (default: settings scan_root, '/')")
    parser.add_argument("--openvpn", metavar="FILE", action="append", default=[], help="OpenVPN .conf/.ovpn (repeatable)")
    parser.add_argument("--wireguard", metavar="FILE", action="append", default=[], help="WireGuard wg*.conf (repeatable)")
    parser.add_argument("--ipsec", metavar="FILE", action="append", default=[],
                        help="ipsec.conf / swanctl.conf / ipsec.secrets (repeatable)")
    parser.add_argument("--scan", action="store_true", help="discover configs under --root")
    parser.add_argument("--deep", action="store_true", help="with --scan: walk the whole tree")
    parser.add_argument("--min-severity", choices=SEVERITIES[:-1], help="hide findings below this severity")
    parser.add_argument("--fail-on", choices=SEVERITIES[:-1], help="exit 2 if any finding at/above severity")
    parser.add_argument("-f", "--format", choices=list(EXPORTERS), help="print report to stdout in this format")
    parser.add_argument("-o", "--output", metavar="FILE", help="write --format output to FILE")
    parser.add_argument("--txt", metavar="FILE", help="export TXT report")
    parser.add_argument("--accept", metavar="FILE", help="JSON list of accepted findings (see the README)")
    parser.add_argument("--baseline", metavar="OLD.json",
                        help="audit, then show what is new and what was resolved since a saved report")
    parser.add_argument("--compare", nargs=2, metavar=("OLD.json", "NEW.json"), help="compare two saved reports")
    parser.add_argument("--md", metavar="FILE", help="export Markdown report")
    parser.add_argument("--json", metavar="FILE", help="export JSON report")
    parser.add_argument("--csv", metavar="FILE", help="export CSV report")
    parser.add_argument("--sarif", metavar="FILE", help="export SARIF 2.1.0 report")
    parser.add_argument("--html", metavar="FILE", help="export HTML report")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalogue")
    parser.add_argument("--tech", choices=["all", "openvpn", "wireguard", "ipsec", "generic"], default="all",
                        help="filter for --list-rules")
    parser.add_argument("--show", metavar="FILE", help="print a config with all secrets masked")
    parser.add_argument("--template", choices=["ovpn-server", "ovpn-client", "wireguard", "swanctl", "ipsec"],
                        help="print a hardened reference template")
    parser.add_argument("--psk-min", type=int, metavar="N", help="minimum PSK length (default 20)")
    parser.add_argument("--no-perms", action="store_true", help="skip file permission checks")
    parser.add_argument("--demo", action="store_true", help="run self-test on temp weak/hardened configs")
    parser.add_argument("-q", "--quiet", action="store_true", help="summary only (terminal output)")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version", version="OVpnAudit " + __version__ + " — Professional Edition")
    args = parser.parse_args(argv)

    if args.no_color:
        ui._NO_COLOR = True
    if args.psk_min:
        CONFIG["psk_min_length"] = max(1, args.psk_min)
    if args.no_perms:
        CONFIG["check_perms"] = False

    by_name = Path(args.output).suffix.lower().lstrip(".") if args.output else ""
    fmt = args.format or (by_name if by_name in EXPORTERS else "txt")
    if args.compare:
        try:
            diff = compare_reports(*(read_report(p) for p in args.compare))
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
        return show_diff(diff, fmt, args.output, args.fail_on or CONFIG.get("fail_on", "none"), _emit)
    if args.list_rules:
        return _emit(rules_listing(args.format or "txt", args.tech), args.output)
    if args.template:
        key = {"ovpn-server": "1", "ovpn-client": "2", "wireguard": "3", "swanctl": "4", "ipsec": "5"}[args.template]
        return _emit(TEMPLATES[key][1], args.output)
    if args.show:
        fp = Path(args.show).expanduser()
        text = read_text(fp)
        if text is None:
            print("[ERROR] cannot read " + str(fp), file=sys.stderr)
            return 1
        return _emit(mask_text(text), args.output)
    if args.demo:
        if not args.output:
            return run_demo(verbose=True)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = run_demo(verbose=True)
        return _emit(_strip_ansi(buf.getvalue()), args.output) or rc

    items: List[Tuple[Path, Optional[str]]] = []
    for f in args.openvpn:
        items.append((Path(f).expanduser(), "openvpn"))
    for f in args.wireguard:
        items.append((Path(f).expanduser(), "wireguard"))
    for f in args.ipsec:
        items.append((Path(f).expanduser(), "ipsec"))
    for f in args.paths:
        items.append((Path(f).expanduser(), None))
    scope_parts = [str(p) for p, _ in items]
    if args.scan or (args.root and not items):
        root = args.root or CONFIG.get("scan_root", "/")
        if not Path(root).expanduser().is_dir():
            print("[ERROR] root not a directory: " + root, file=sys.stderr)
            return 1
        found = discover(root, deep=args.deep)
        print("[*] discovered " + str(len(found)) + " config file(s) under " + root, file=sys.stderr)
        items.extend(found)
        scope_parts.append("scan:" + root)
    if not items:
        parser.print_help()
        return 1
    missing = [str(p) for p, _ in items if not p.exists()]
    for m in missing:
        print("[!] not found: " + m, file=sys.stderr)
    if missing and len(missing) == len(items):
        return 1

    skipped = [(str(p), why) for p, _ in items for why in [why_unknown(p)] if why]
    named = {str(Path(p).expanduser()) for p in args.openvpn + args.wireguard + args.ipsec + args.paths}
    for p, why in skipped:
        if p not in missing:
            print(("[ERROR] " if p in named else "[!] skipped, ") + f"not graded: {p} ({why})", file=sys.stderr)
    items = [i for i in items if str(i[0]) not in dict(skipped)]
    if not items:
        return 1
    accepted = []
    if args.accept or CONFIG.get("accept_file"):
        try:
            accepted = load_accepted(args.accept or CONFIG["accept_file"])
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
    rep = audit_paths(items, scope=", ".join(scope_parts))
    if not rep["summary"]["audited"]:
        print("[ERROR] nothing to audit: no VPN configuration recognised", file=sys.stderr)
        return 1
    if accepted:
        rep = apply_accepted(rep, accepted)
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    view = filter_report(rep, min_sev)
    view = dict(view, min_severity=min_sev)
    if args.baseline:
        try:
            diff = compare_reports(read_report(args.baseline), view)
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
        return show_diff(diff, fmt, args.output, args.fail_on or CONFIG.get("fail_on", "none"), _emit)
    rc = 1 if any(p in named for p, _ in skipped) else 0
    exports = {"txt": args.txt, "md": args.md, "json": args.json, "csv": args.csv, "sarif": args.sarif,
               "html": args.html}
    for k, dest in exports.items():
        if dest:
            if _emit(EXPORTERS[k][0](view), dest):
                rc = 1
    if args.format or args.output:
        if _emit(EXPORTERS[fmt][0](view), args.output):
            rc = 1
    elif args.quiet:
        render_summary(view)
    else:
        render_report(view, min_sev)
    if args.fail_on:
        ws = worst_severity(rep)
        if sev_at_least(ws, args.fail_on) and ws != "pass":
            print("[FAIL] worst finding '" + ws + "' ≥ --fail-on " + args.fail_on, file=sys.stderr)
            return 2
    return rc
