from __future__ import annotations

from typing import Any, Callable, Dict, List

from .audit import finalize_target, summarise
from .masking import mask_line

# ═══════════════════════════════════════════════════════════════
# ONE FORM OF THE FINDINGS FOR THE PAGE, THE COMPARISON AND THE ACCEPTED LIST
# ═══════════════════════════════════════════════════════════════


def _plain(f: Dict[str, Any]) -> Dict[str, Any]:
    return {"rule": f["rule"], "severity": f["severity"], "title": f["title"], "file": str(f["file"]),
            "line": int(f.get("line") or 0), "target": "", "evidence": mask_line(str(f.get("evidence") or "")),
            "detail": str(f.get("detail") or ""), "fix": str(f.get("fix") or ""),
            "refs": " / ".join(x for x in (f.get("cwe"), f.get("mitre")) if x and x != "-")}


def findings_of(rep: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [_plain(f) for t in rep["targets"] for f in t["findings"] if f["severity"] != "pass"]


def with_findings(rep: Dict[str, Any], keep: Callable[[Dict[str, Any]], bool]) -> Dict[str, Any]:
    """The report with only the findings that `keep` wants, scored again."""
    targets = [finalize_target(dict(t, findings=[f for f in t["findings"] if keep(_plain(f))])) for t in rep["targets"]]
    return dict(rep, targets=targets, summary=summarise(targets))


def head_of(rep: Dict[str, Any]) -> Dict[str, Any]:
    return {"generated": rep["generated"], "root": "", "score": rep["summary"]["score"], "grade": rep["summary"]["grade"],
            "targets": [[t["tech"], t["file"], t["grade"]] for t in rep["targets"]], "notes": []}
