"""SARIF 2.1.0 output (GitHub code scanning, VS Code SARIF viewer, ...).

Ogni regola porta la sua pagina (`help`, in testo e in Markdown: cosa significa, perche' e' un problema, come
correggerla, gli esempi), il link al file delle pagine (`helpUri`) e, solo per le regole di sicurezza, il tag
`security` e `security-severity` (la gravita' piu' alta tra i suoi risultati): GitHub ordina e filtra gli avvisi di
code scanning con questi due campi.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from tcv import __version__
from tcv.engine import ScanResult
from tcv.lingua import N_, messaggio_di, note_di, percorso_di, tr
from tcv.models import SECURITY_CATEGORIES, Severity, Status

_LEVEL = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning",
          Severity.LOW: "note", Severity.INFO: "note"}
_SCORE = {Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.5",
          Severity.LOW: "3.0", Severity.INFO: "0.0"}
_PAGINE_URI = "https://github.com/Z0CC0/THE-CODE-VERIFIER/blob/main/src/tcv/regole/{strumento}.pagine.toml"
_FENCE = {"testo": "", "csharp": "csharp", "mql": "cpp", "dockerfile": "dockerfile"}


def _markdown(p: dict) -> str:
    """La pagina della regola in Markdown (GitHub la mostra accanto all'avviso)."""
    righe = [f"**{p['titolo']}**", "", tr("**Cosa significa**"), "", p["significa"], "",
             tr("**Perche' e' un problema**"), "", p["perche"], "", tr("**Come correggerlo**"), "", p["correggi"]]
    for titolo, chiave in ((N_("Sbagliato"), "sbagliato"), (N_("Corretto"), "corretto")):
        if p.get(chiave):
            fence = "````" if "```" in p[chiave] else "```"
            righe += ["", f"**{tr(titolo)}**", "", fence + _FENCE.get(p["linguaggio"], p["linguaggio"]), p[chiave], fence]
    if p.get("anche"):
        righe += ["", tr("Vale anche per: ") + ", ".join(f"`{a}`" for a in p["anche"])]
    return "\n".join(righe)


def _regola(f) -> dict:
    from tcv import pagine
    rid = f"{f.tool}/{f.rule_id}"
    regola: dict[str, Any] = {"id": rid, "name": f.rule_id, "shortDescription": {"text": f"{f.tool}: {f.rule_id}"},
                              "properties": {"tags": [*f.cwe, f.category.value]}}
    p = pagine.trova(f.tool, f.rule_id)
    if p:
        regola["shortDescription"] = {"text": p["titolo"]}
        regola["fullDescription"] = {"text": p["significa"]}
        regola["help"] = {"text": pagine.testo(p), "markdown": _markdown(p)}
        regola["helpUri"] = _PAGINE_URI.format(strumento=p["strumento"])
    return regola


def _segna_sicurezza(regola: dict, f) -> None:
    """Il tag `security` e la gravita' piu' alta tra i risultati di sicurezza della regola."""
    prop = regola["properties"]
    if "security" not in prop["tags"]:
        prop["tags"].append("security")
    if float(_SCORE[f.severity]) > float(prop.get("security-severity", "-1")):
        prop["security-severity"] = _SCORE[f.severity]


def _risultato(f, rid: str) -> dict[str, Any]:
    """Un risultato SARIF: messaggio, posizione, percorso dei dati, soppressione e stato rispetto al confronto."""
    res: dict[str, Any] = {
        "ruleId": rid,
        "level": _LEVEL[f.severity],
        "message": {"text": messaggio_di(f) + ("\n" + "\n".join(note_di(f)) if f.notes else "")},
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
                "message": {"text": text}}} for p, line, text in percorso_di(f)]}]}]
    if f.status is Status.SUPPRESSED:
        res["suppressions"] = [{"kind": "external",
                                "justification": "; ".join(note_di(f))[:1000]}]
    if f.baseline:
        res["baselineState"] = "new" if f.baseline in ("new", "tornato") else "unchanged"
    return res


def to_sarif(result: ScanResult) -> dict:
    rules: dict[str, dict] = {}
    results = []
    for f in result.findings:
        if f.da_semplificare:
            continue  # non e' un problema: GitHub lo mostrerebbe fra gli avvisi
        rid = f"{f.tool}/{f.rule_id}"
        if rid not in rules:
            rules[rid] = _regola(f)
        if f.category in SECURITY_CATEGORIES:  # la gravita' piu' alta tra i risultati della regola
            _segna_sicurezza(rules[rid], f)
        results.append(_risultato(f, rid))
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
