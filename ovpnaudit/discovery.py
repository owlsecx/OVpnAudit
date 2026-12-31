

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, Tuple, os, re, sys
from .audit import audit_file, build_report, detect_tech
from .config import CONFIG
from .fs_helpers import read_text
from .ui import progress_bar, terminal_width

# ═══════════════════════════════════════════════════════════════
# DISCOVERY (filesystem sweep)
# ═══════════════════════════════════════════════════════════════

_SCAN_DIRS = [
    "etc/openvpn", "etc/openvpn/server", "etc/openvpn/client", "etc/openvpn2",
    "etc/wireguard", "etc/ipsec.d", "etc/strongswan", "etc/strongswan.d",
    "etc/swanctl", "etc/swanctl/conf.d", "etc/libreswan", "etc/NetworkManager/system-connections",
    "usr/local/etc/openvpn", "usr/local/etc/wireguard", "usr/local/etc/ipsec.d",
    "opt/openvpn", "opt/wireguard", "var/lib/openvpn",
]
_SCAN_FILES = ["etc/ipsec.conf", "etc/ipsec.secrets", "etc/strongswan/ipsec.conf",
               "etc/strongswan/ipsec.secrets", "etc/swanctl/swanctl.conf",
               "usr/local/etc/ipsec.conf", "usr/local/etc/ipsec.secrets"]
_CAND_RE = re.compile(r"(\.ovpn$|\.conf$|\.secrets$|^wg\d*$|\.cnf$|^ipsec\.)", re.I)

def _safe_is(p, kind: str) -> bool:
    """Path.is_file()/is_dir()/exists() that treat unreadable paths as absent instead of raising."""
    try:
        if kind == "f":
            return p.is_file()
        if kind == "d":
            return p.is_dir()
        return p.exists()
    except OSError:
        return False


def _safe_list(fn):
    """Materialise a directory listing, returning [] when the directory cannot be read."""
    try:
        return list(fn())
    except OSError:
        return []


def discover(root: str = "/", deep: bool = False, max_files: int = 2000) -> List[Tuple[Path, Optional[str]]]:
    """Find VPN configuration files below root. deep=True walks the whole tree."""
    base = Path(root).expanduser()
    found: Dict[str, Optional[str]] = {}
    follow = bool(CONFIG.get("follow_symlinks", False))

    def consider(fp: Path) -> None:
        if len(found) >= max_files:
            return
        try:
            if fp.is_symlink() and not follow:
                return
            if not _safe_is(fp, "f"):
                return
        except OSError:
            return
        if not _CAND_RE.search(fp.name) and fp.suffix not in (".nmconnection",):
            return
        text = read_text(fp)
        if text is None:
            return
        t = detect_tech(fp, text)
        if t:
            found[str(fp)] = t

    def walk(d: Path, depth: int) -> None:
        try:
            entries = list(os.scandir(d))
        except OSError:
            return
        for e in entries:
            try:
                if e.is_dir(follow_symlinks=follow):
                    if depth > 0 and e.name not in ("proc", "sys", "dev", "run", "snap", "node_modules", ".git"):
                        walk(Path(e.path), depth - 1)
                else:
                    consider(Path(e.path))
            except OSError:
                continue

    if deep or not any(_safe_is(base / d, "e") for d in _SCAN_DIRS + _SCAN_FILES):
        walk(base, 8 if deep else 4)
    else:
        for f in _SCAN_FILES:
            consider(base / f)
        for d in _SCAN_DIRS:
            dp = base / d
            if _safe_is(dp, "d"):
                walk(dp, 3)
    return [(Path(k), v) for k, v in sorted(found.items())]

def audit_paths(items: List[Tuple[Path, Optional[str]]], scope: str = "",
                show_progress: bool = False) -> Dict[str, Any]:
    targets: List[Dict[str, Any]] = []
    total = len(items)
    for i, (p, t) in enumerate(items, 1):
        if show_progress and sys.stdout.isatty():
            sys.stdout.write("\r" + progress_bar(i, total, label=p.name[:30]) + " " * 6)
            sys.stdout.flush()
        if _safe_is(p, "d"):
            for fp, ft in discover(str(p), deep=True):
                targets.append(audit_file(fp, ft))
        else:
            targets.append(audit_file(p, t))
    if show_progress and sys.stdout.isatty() and total:
        sys.stdout.write("\r" + " " * (terminal_width() - 1) + "\r")
    return build_report(targets, scope)
