"""Command line interface: `tcv tools` and `tcv scan`."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from tcv import __version__
from tcv.models import SECURITY_CATEGORIES, Severity, ToolState
from tcv.tools import all_tools
from tcv.tools.base import current_os


def _split(value: str | None) -> list[str] | None:
    return [v.strip().lower() for v in value.split(",") if v.strip()] if value else None


def _configure_stdout() -> None:
    # Windows consoles default to a legacy code page.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def cmd_tools(args) -> int:
    rows = []
    for t in all_tools():
        state, detail = t.availability()
        exe = t.executable() if state is ToolState.OK else None
        rows.append({
            "name": t.name,
            "state": state.value,
            "description": t.description,
            "executable": exe,
            "install": t.install_hint() if state is ToolState.MISSING else "",
            "note": detail if state is ToolState.SKIPPED else "",
        })
    if args.json:
        print(json.dumps(rows, indent=2, ensure_ascii=False))
        return 0
    print(f"THE CODE VERIFIER {__version__} - sistema: {current_os()}\n")
    for r in rows:
        print(f"{r['name']:<12} {r['state'].upper():<8} {r['description']}")
        if r["install"]:
            print(f"{'':<21} installa: {r['install']}")
        if r["note"]:
            print(f"{'':<21} nota: {r['note']}")
    return 0


def cmd_scan(args) -> int:
    from tcv.engine import scan
    from tcv.report import write_html, write_json

    root = Path(args.path)
    out_dir = Path(args.out) if args.out else root / "tcv-report"
    progress = None if args.quiet else (lambda name: print(f"  - {name} ...", flush=True))
    if not args.quiet:
        print(f"Scansione di {root.resolve()}")
    try:
        result = scan(root, only=_split(args.only), skip=_split(args.skip), progress=progress)
    except ValueError as exc:
        print(f"errore: {exc}", file=sys.stderr)
        return 2

    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = write_json(result, out_dir / "report.json")
    html_path = None if args.no_html else write_html(result, out_dir / "report.html")

    s = result.scores
    print()
    for r in result.runs:
        line = f"  {r.name:<12} {r.state.value:<8} {len(r.findings):>5} risultati"
        if r.state in (ToolState.FAILED, ToolState.MISSING) and r.detail:
            line += f"  ({r.detail[:120]})"
        print(line)
    print(f"\nSicurezza: {s.security}/100   Probabili difetti: {s.quality}/100")
    print(f"Attivi: {len(result.active)}   Soppressi con motivo: {len(result.suppressed)}")
    gaps = result.coverage_gaps()
    if gaps:
        print(f"Attenzione: copertura incompleta ({len(gaps)} strumenti non eseguiti o falliti)")
    print(f"\nReport: {json_path}" + (f"\n        {html_path}" if html_path else ""))

    if args.fail_on:
        threshold = Severity(args.fail_on)
        hit = [f for f in result.active
               if f.category in SECURITY_CATEGORIES and f.severity.rank >= threshold.rank]
        if hit:
            print(f"\n{len(hit)} risultati di sicurezza >= {threshold.value}: esito NEGATIVO")
            return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="tcv",
        description="THE CODE VERIFIER: analisi statica con filtro del rumore basato sul contesto.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    t = sub.add_parser("tools", help="mostra gli strumenti installati e come installare i mancanti")
    t.add_argument("--json", action="store_true")
    t.set_defaults(func=cmd_tools)

    s = sub.add_parser("scan", help="analizza una cartella")
    s.add_argument("path", nargs="?", default=".")
    s.add_argument("--out", help="cartella del report (default: <path>/tcv-report)")
    s.add_argument("--only", help="esegui solo questi strumenti, es. bandit,gitleaks")
    s.add_argument("--skip", help="salta questi strumenti")
    s.add_argument("--fail-on", choices=[v.value for v in Severity],
                   help="esci con codice 1 se ci sono risultati di sicurezza di questa gravita' o superiore")
    s.add_argument("--no-html", action="store_true")
    s.add_argument("--quiet", action="store_true")
    s.set_defaults(func=cmd_scan)
    return p


def main(argv: list[str] | None = None) -> int:
    _configure_stdout()
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
