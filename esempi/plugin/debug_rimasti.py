"""Example plugin for THE CODE VERIFIER: the debug statements left in the code.

Reads the list of files to look at (--elenco, one per line, relative to the current folder) and writes the
findings in TCV's simple JSON (or in SARIF 2.1.0 with --sarif) to the --uscita file. Standard library only.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

REGOLE = [
    ("breakpoint", re.compile(r"^\s*breakpoint\(\s*\)"), (".py",), "breakpoint() stops the program"),
    ("pdb", re.compile(r"\b(?:i?pdb|pudb)\.set_trace\(\s*\)"), (".py",), "pdb.set_trace() stops the program"),
    ("debugger", re.compile(r"^\s*debugger\s*;?\s*$"), (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"),
     "debugger; stops the program when the developer tools are open"),
    ("console-log", re.compile(r"^\s*console\.log\("), (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"),
     "console.log left in the code"),
]
GRAVITA = {"breakpoint": "medium", "pdb": "medium", "debugger": "medium", "console-log": "info"}


def cerca(percorsi: list[str]) -> list[dict]:
    out = []
    for rel in percorsi:
        path = Path(rel)
        if any(p in ("test", "tests") for p in path.parts):
            continue  # in tests debugging is normal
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
    ap.add_argument("--elenco", required=True, help="file with the paths to look at, one per line")
    ap.add_argument("--uscita", required=True, help="where to write the findings")
    ap.add_argument("--sarif", action="store_true", help="write SARIF 2.1.0 instead of the simple JSON")
    args = ap.parse_args()
    percorsi = [r.strip() for r in Path(args.elenco).read_text(encoding="utf-8").splitlines() if r.strip()]
    risultati = cerca(percorsi)
    dati = sarif(risultati) if args.sarif else {"results": risultati}
    Path(args.uscita).write_text(json.dumps(dati, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
