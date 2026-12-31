

from __future__ import annotations
from .deps import Any, Dict, Optional, Path, datetime, hashlib, stat
from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# FILESYSTEM HELPERS
# ═══════════════════════════════════════════════════════════════

def file_meta(path: Path) -> Dict[str, Any]:
    meta: Dict[str, Any] = {"exists": False}
    try:
        st = path.stat()
    except OSError as e:
        meta["error"] = str(e)
        return meta
    mode = stat.S_IMODE(st.st_mode)
    meta.update({
        "exists": True, "size": st.st_size, "mode": oct(mode), "mode_int": mode,
        "uid": st.st_uid, "gid": st.st_gid,
        "world_readable": bool(mode & stat.S_IROTH),
        "world_writable": bool(mode & stat.S_IWOTH),
        "group_readable": bool(mode & stat.S_IRGRP),
        "group_writable": bool(mode & stat.S_IWGRP),
        "mtime": datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
        "sha256": "",
    })
    try:
        import pwd
        meta["owner"] = pwd.getpwuid(st.st_uid).pw_name
    except (ImportError, KeyError):
        meta["owner"] = str(st.st_uid)
    return meta

def read_text(path: Path) -> Optional[str]:
    max_kb = int(CONFIG.get("max_file_kb", 512))
    try:
        if path.stat().st_size > max_kb * 1024:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:4096]:
        return None
    return data.decode("utf-8", errors="replace")

def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()

def resolve_ref(base: Path, ref: str) -> Path:
    p = Path(ref.strip().strip('"').strip("'")).expanduser()
    if not p.is_absolute():
        p = base.parent / p
    return p
