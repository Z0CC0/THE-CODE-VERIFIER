"""Compare a scan with a previous report.json."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from tcv.lingua import tr
from tcv.models import Finding, Status


@dataclass
class BaselineDiff:
    source: str
    new: int = 0
    existing: int = 0
    resolved: list[dict] = field(default_factory=list)
    returned: int = 0  # tornati: c'erano, erano spariti, ricompaiono (non contati in new)

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "new": self.new,
            "returned": self.returned,
            "existing": self.existing,
            "resolved": len(self.resolved),
            "resolved_findings": self.resolved,
        }


def load_report(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(tr("baseline non leggibile ({percorso}): {errore}", percorso=path, errore=exc)) from exc
    if "findings" not in data:
        raise ValueError(tr("{percorso} non e' un report di THE CODE VERIFIER", percorso=path))
    return data


def compare(findings: list[Finding], baseline: dict, source: str) -> BaselineDiff:
    old_active = {
        f["fingerprint"]: f for f in baseline.get("findings", [])
        if f.get("fingerprint") and f.get("status") == "active"
    }
    diff = BaselineDiff(source=source)
    current = set()
    for f in findings:
        if f.status is not Status.ACTIVE:
            continue
        current.add(f.fingerprint)
        if f.fingerprint in old_active:
            f.baseline = "existing"
            diff.existing += 1
        else:
            f.baseline = "new"
            diff.new += 1
    for fp, f in old_active.items():
        if fp not in current:
            diff.resolved.append({
                k: f.get(k) for k in ("tool", "rule_id", "severity", "path", "line", "message")
            })
    return diff
