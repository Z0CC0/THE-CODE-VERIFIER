"""SARIF 2.1.0 output (GitHub code scanning, VS Code SARIF viewer, ...)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from tcv import __version__
from tcv.engine import ScanResult
from tcv.models import Severity, Status

_LEVEL = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning",
          Severity.LOW: "note", Severity.INFO: "note"}
_SCORE = {Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.5",
          Severity.LOW: "3.0", Severity.INFO: "0.0"}


def to_sarif(result: ScanResult) -> dict:
    rules: dict[str, dict] = {}
    results = []
    for f in result.findings:
        rid = f"{f.tool}/{f.rule_id}"
        if rid not in rules:
            tags = [c for c in f.cwe] + [f.category.value]
            rules[rid] = {
                "id": rid,
                "name": f.rule_id,
                "shortDescription": {"text": f"{f.tool}: {f.rule_id}"},
                "properties": {"tags": tags, "security-severity": _SCORE[f.severity]},
            }
        res: dict[str, Any] = {
            "ruleId": rid,
            "level": _LEVEL[f.severity],
            "message": {"text": f.message + ("\n" + "\n".join(f.notes) if f.notes else "")},
            "partialFingerprints": {"tcv/v1": f.fingerprint or ""},
            "properties": {"severity": f.severity.value, "category": f.category.value,
                           "alsoReportedBy": f.also_reported_by, "review": f.review},
        }
        if f.path:
            loc: dict[str, Any] = {"artifactLocation": {"uri": f.path, "uriBaseId": "%SRCROOT%"}}
            if f.line:
                loc["region"] = {"startLine": f.line}
            res["locations"] = [{"physicalLocation": loc}]
        if f.trace:
            res["codeFlows"] = [{"threadFlows": [{"locations": [
                {"location": {"physicalLocation": {
                    "artifactLocation": {"uri": p, "uriBaseId": "%SRCROOT%"}, "region": {"startLine": line}},
                    "message": {"text": text}}} for p, line, text in f.trace]}]}]
        if f.status is Status.SUPPRESSED:
            res["suppressions"] = [{"kind": "external",
                                    "justification": "; ".join(f.notes)[:1000]}]
        if f.baseline:
            res["baselineState"] = "new" if f.baseline == "new" else "unchanged"
        results.append(res)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "THE CODE VERIFIER",
                "version": __version__,
                "informationUri": "https://github.com/Z0CC0/THE-CODE-VERIFIER",
                "rules": list(rules.values()),
            }},
            **({} if result.senza_percorsi else
               {"originalUriBaseIds": {"%SRCROOT%": {"uri": result.root.resolve().as_uri() + "/"}}}),
            "results": results,
        }],
    }


def write_sarif(result: ScanResult, path: Path) -> Path:
    path.write_text(json.dumps(to_sarif(result), indent=2, ensure_ascii=False), encoding="utf-8")
    return path
