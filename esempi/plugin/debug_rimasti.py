"""Plugin di esempio per THE CODE VERIFIER: le istruzioni di debug dimenticate nel codice.

Legge l'elenco dei file da guardare (--elenco, uno per riga, relativi alla cartella corrente) e scrive i
risultati nel JSON semplice di TCV (o in SARIF 2.1.0 con --sarif) nel file --uscita. Solo libreria standard.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

REGOLE = [
    ("breakpoint", re.compile(r"^\s*breakpoint\(\s*\)"), (".py",), "breakpoint() ferma il programma"),
    ("pdb", re.compile(r"\b(?:i?pdb|pudb)\.set_trace\(\s*\)"), (".py",), "pdb.set_trace() ferma il programma"),
    ("debugger", re.compile(r"^\s*debugger\s*;?\s*$"), (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"),
     "debugger; ferma il programma con gli strumenti per sviluppatori aperti"),
    ("console-log", re.compile(r"^\s*console\.log\("), (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"),
     "console.log lasciato nel codice"),
]
GRAVITA = {"breakpoint": "medium", "pdb": "medium", "debugger": "medium", "console-log": "info"}


def cerca(percorsi: list[str]) -> list[dict]:
    out = []
    for rel in percorsi:
        path = Path(rel)
        if any(p in ("test", "tests") for p in path.parts):
            continue  # nei collaudi il debug e' normale
        try:
            righe = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for n, riga in enumerate(righe, 1):
            for regola, schema, estensioni, messaggio in REGOLE:
                if path.suffix.lower() in estensioni and schema.search(riga):
                    out.append({"path": rel, "line": n, "rule": regola, "message": messaggio,
                                "severity": GRAVITA[regola], "category": "bug"})
    return out


def sarif(risultati: list[dict]) -> dict:
    livelli = {"medium": "warning", "info": "note"}
    return {"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "debug-rimasti", "rules": [{"id": r[0]} for r in REGOLE]}},
        "results": [{"ruleId": r["rule"], "level": livelli.get(r["severity"], "warning"),
                     "message": {"text": r["message"]},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": r["path"]},
                                                         "region": {"startLine": r["line"]}}}]}
                    for r in risultati]}]}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--elenco", required=True, help="file con i percorsi da guardare, uno per riga")
    ap.add_argument("--uscita", required=True, help="dove scrivere i risultati")
    ap.add_argument("--sarif", action="store_true", help="scrive SARIF 2.1.0 invece del JSON semplice")
    args = ap.parse_args()
    percorsi = [r.strip() for r in Path(args.elenco).read_text(encoding="utf-8").splitlines() if r.strip()]
    risultati = cerca(percorsi)
    dati = sarif(risultati) if args.sarif else {"results": risultati}
    Path(args.uscita).write_text(json.dumps(dati, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
