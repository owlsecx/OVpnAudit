

from __future__ import annotations
from .interactive import module_compare_reports
from .deps import sys, time
from .constants import __website__
from .demo import run_demo
from .interactive import module_about, module_compare, module_export_last, module_rules, module_scan, module_settings, module_single, module_templates, module_view_masked, module_wgkey
from .ui import C, _NO_COLOR, banner, clear, color, err, pause, terminal_width, warn

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════

_MENU_ITEMS = [
    ("1",  C.GREEN,   "System Sweep",        "discover & audit all VPN configs"),
    ("2",  C.GREEN,   "Auto-detect File",    "audit any file or directory"),
    ("3",  C.CYAN,    "OpenVPN Audit",       "server / client .conf / .ovpn"),
    ("4",  C.CYAN,    "WireGuard Audit",     "wg*.conf keys, peers, hooks"),
    ("5",  C.CYAN,    "IPsec Audit",         "ipsec.conf / swanctl / secrets"),
    ("6",  C.MAGENTA, "Compare Configs",     "fixed vs. new findings"),
    ("7",  C.MAGENTA, "Masked Viewer",       "view a config with secrets masked"),
    ("8",  C.MAGENTA, "WireGuard Key Tool",  "derive & validate public keys"),
    ("9",  C.BLUE,    "Hardened Templates",  "reference configs to copy"),
    ("10", C.BLUE,    "Rule Catalogue",      "CWE / MITRE mapped checks"),
    ("11", C.BLUE,    "Export Last Report",  "TXT / MD / JSON / CSV / SARIF"),
    ("12", C.BLUE,    "Demo / Self-Test",    "weak vs. hardened sample set"),
    ("C",  C.CYAN,    "Compare Reports",     "what is new, what was resolved"),
    ("S",  C.YELLOW,  "Settings",            "severity floor, PSK length ..."),
    ("A",  C.YELLOW,  "About",               "version & scoring model"),
    ("X",  C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1":  module_scan,
    "2":  lambda: module_single(None, "Auto-detect Audit"),
    "3":  lambda: module_single("openvpn", "OpenVPN Configuration Audit"),
    "4":  lambda: module_single("wireguard", "WireGuard Configuration Audit"),
    "5":  lambda: module_single("ipsec", "IPsec Configuration Audit"),
    "6":  module_compare,
    "7":  module_view_masked,
    "8":  module_wgkey,
    "9":  module_templates,
    "10": module_rules,
    "11": module_export_last,
    "12": lambda: run_demo(True),
    "C":  module_compare_reports,
    "S":  module_settings,
    "A":  module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if _NO_COLOR else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            choice = "X"
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
