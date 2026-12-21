"""Command line interface: `tcv tools` and `tcv scan`."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from tcv import __version__
from tcv.models import Severity, ToolState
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


FORMATS = ("json", "html", "sarif", "md", "review", "sbom", "dashboard")


def cmd_scan(args) -> int:
    from tcv.engine import gate_failures, scan
    from tcv.report import write_html, write_json, write_markdown
    from tcv.review import render_review_document
    from tcv.sarif import write_sarif

    def write_sbom_file(result, path):
        from tcv import __version__ as v
        from tcv.deps import collect, fill_licenses, write_sbom
        from tcv.tools.tests_runner import project_python

        deps = collect(result.context)
        fill_licenses(deps, result.context, project_python(result.root))
        return write_sbom(path, deps, result.root.name, v, result.started)

    def write_dash(result, path):
        from tcv.history import write_dashboard
        return write_dashboard(result.root, path)

    def write_review(result, path):
        path.write_text(render_review_document(result, result.source), encoding="utf-8")
        return path

    root = Path(args.path)
    out_dir = Path(args.out) if args.out else root / "tcv-report"
    formats = _split(args.format) or ["json", "html"]
    bad = [f for f in formats if f not in FORMATS]
    if bad:
        print(f"errore: formato sconosciuto {', '.join(bad)} (disponibili: {', '.join(FORMATS)})",
              file=sys.stderr)
        return 2
    if "json" not in formats:
        formats.insert(0, "json")  # always kept: it is the baseline for the next scan

    def progress(name, run_):
        if not args.quiet:
            print(f"  - {name:<14} {run_.state.value}", flush=True)

    if not args.quiet:
        print(f"Scansione di {root.resolve()}")
    try:
        result = scan(root, only=_split(args.only), skip=_split(args.skip), progress=progress,
                      jobs=args.jobs, baseline_path=Path(args.baseline) if args.baseline else None)
    except ValueError as exc:
        print(f"errore: {exc}", file=sys.stderr)
        return 2

    out_dir.mkdir(parents=True, exist_ok=True)
    if not args.no_history:
        from tcv import __version__ as v
        from tcv.history import append, entry_for
        append(result.root, entry_for(result, v))
    written = []
    writers = {"json": (write_json, "report.json"), "html": (write_html, "report.html"),
               "sarif": (write_sarif, "report.sarif"), "md": (write_markdown, "report.md"),
               "review": (write_review, "review.md"),
               "sbom": (write_sbom_file, "sbom.cdx.json"),
               "dashboard": (write_dash, "dashboard.html")}
    for fmt in formats:
        fn, name = writers[fmt]
        written.append(fn(result, out_dir / name))

    s = result.scores
    print()
    for r in result.runs:
        if r.state is ToolState.SKIPPED and not args.verbose:
            continue
        line = f"  {r.name:<14} {r.state.value:<8} {len(r.findings):>5} risultati"
        if r.state in (ToolState.FAILED, ToolState.MISSING) and r.detail:
            line += f"  ({r.detail[:120]})"
        print(line)
    print(f"\nSicurezza: {s.security}/100   Probabili difetti: {s.quality}/100")
    print(f"Attivi: {len(result.active)}   Soppressi con motivo: {len(result.suppressed)}")
    if result.reviews_applied or "review" in formats:
        pending = sum(1 for f in result.active if not f.review)
        print(f"Revisione: {result.reviews_applied} verdetti applicati, {pending} risultati da rivedere")
    if result.baseline:
        b = result.baseline
        print(f"Rispetto al confronto: {b.new} nuovi, {b.existing} gia presenti, {len(b.resolved)} risolti")
    gaps = result.coverage_gaps()
    if gaps:
        print(f"Attenzione: copertura incompleta ({len(gaps)} strumenti non installati o falliti)")
    print("\nReport: " + "\n        ".join(str(w) for w in written))

    fail_on = args.fail_on or result.config.gate_fail_on
    only_new = args.only_new or result.config.gate_only_new
    hits = gate_failures(result, fail_on, only_new)
    if hits:
        scope = "nuovi " if only_new and result.baseline else ""
        print(f"\n{len(hits)} risultati di sicurezza {scope}>= {fail_on}: esito NEGATIVO")
        return 1
    return 0


def cmd_setup(args) -> int:
    from tcv.setup import execute, plan

    steps = plan(_split(args.only))
    if not steps:
        print("Tutti gli strumenti applicabili a questo sistema sono gia' installati.")
        return 0
    auto = [s for s in steps if s.automatic]
    manual = [s for s in steps if not s.automatic]
    print(f"Sistema: {current_os()} - strumenti mancanti: {len(steps)}\n")
    for s in auto:
        print(f"  {s.tool:<14} {s.manager}: {s.package}")
    for s in manual:
        print(f"  {s.tool:<14} manuale: {s.manual_hint}")
    if not auto:
        return 0
    print()
    results = execute(steps, assume_yes=args.yes, dry_run=args.dry_run)
    print("\nEsito:")
    for tool, outcome in results.items():
        print(f"  {tool:<14} {outcome}")
    if any(o == "installato" for o in results.values()):
        print("\nSe un programma risulta ancora mancante, chiudere e riaprire il terminale "
              "(il PATH si aggiorna solo nelle nuove finestre), poi: tcv tools")
    return 1 if any(o.startswith("errore") for o in results.values()) else 0


def cmd_dashboard(args) -> int:
    from tcv.history import load, write_dashboard

    root = Path(args.path)
    out = Path(args.out) if args.out else root / "tcv-report"
    out.mkdir(parents=True, exist_ok=True)
    path = write_dashboard(root.resolve(), out / "dashboard.html")
    print(f"{len(load(root))} scansioni - {path}")
    return 0


def cmd_hook(args) -> int:
    from tcv.hooks import install, uninstall

    root = Path(args.path)
    if args.hook_command == "uninstall":
        print("hook rimosso" if uninstall(root) else "nessun hook di THE CODE VERIFIER da rimuovere")
        return 0
    try:
        path = install(root, fail_on=args.fail_on, force=args.force)
    except ValueError as exc:
        print(f"errore: {exc}", file=sys.stderr)
        return 2
    print(f"Installato {path}: blocca i commit con nuovi problemi di sicurezza >= {args.fail_on}.")
    print("Per confrontare solo i problemi nuovi, tenere un report in tcv-report/report.json (tcv scan .).")
    return 0


def cmd_init(args) -> int:
    from tcv.config import CONFIG_FILENAME, TEMPLATE

    target = Path(args.path) / CONFIG_FILENAME
    if target.exists() and not args.force:
        print(f"{target} esiste gia (usa --force per sovrascriverlo)", file=sys.stderr)
        return 2
    target.write_text(TEMPLATE, encoding="utf-8")
    print(f"Creato {target}")
    return 0


def cmd_review_apply(args) -> int:
    from tcv.review import REVIEWS_FILENAME, store_verdicts, validate_verdicts

    try:
        data = json.loads(Path(args.verdicts).read_text(encoding="utf-8"))
        verdicts = validate_verdicts(data)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"errore: {exc}", file=sys.stderr)
        return 2
    root = Path(args.project)
    added, updated = store_verdicts(root, verdicts)
    print(f"{root / REVIEWS_FILENAME}: {added} verdetti aggiunti, {updated} aggiornati")
    print("Rilanciare `tcv scan` per vedere il report con i verdetti applicati.")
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
    s.add_argument("--format", help=f"formati separati da virgola: {', '.join(FORMATS)} (default: json,html)")
    s.add_argument("--baseline", help="report.json di una scansione precedente: segna nuovi/risolti")
    s.add_argument("--fail-on", choices=[v.value for v in Severity],
                   help="esci con codice 1 se ci sono risultati di sicurezza di questa gravita' o superiore")
    s.add_argument("--only-new", action="store_true",
                   help="con --baseline, --fail-on considera solo i risultati nuovi")
    s.add_argument("--jobs", type=int, help="strumenti eseguiti in parallelo (default: fino a 4)")
    s.add_argument("--no-history", action="store_true",
                   help="non registrare questa scansione in .tcv-history.jsonl")
    s.add_argument("--quiet", action="store_true")
    s.add_argument("--verbose", action="store_true", help="mostra anche gli strumenti saltati")
    s.set_defaults(func=cmd_scan)

    r = sub.add_parser("review", help="revisione assistita dei risultati")
    rsub = r.add_subparsers(dest="review_command", required=True)
    ra = rsub.add_parser("apply", help="salva nel progetto i verdetti di un file JSON")
    ra.add_argument("verdicts", help="file JSON con la lista 'reviews'")
    ra.add_argument("--project", default=".", help="cartella del progetto (default: .)")
    ra.set_defaults(func=cmd_review_apply)

    st = sub.add_parser("setup", help="installa gli strumenti mancanti (chiede conferma per ognuno)")
    st.add_argument("--only", help="solo questi strumenti, es. gitleaks,trivy")
    st.add_argument("--yes", action="store_true", help="installa senza chiedere conferma")
    st.add_argument("--dry-run", action="store_true", help="mostra i comandi senza eseguirli")
    st.set_defaults(func=cmd_setup)

    d = sub.add_parser("dashboard", help="grafico dell'andamento delle scansioni registrate")
    d.add_argument("path", nargs="?", default=".")
    d.add_argument("--out", help="cartella di output (default: <path>/tcv-report)")
    d.set_defaults(func=cmd_dashboard)

    h = sub.add_parser("hook", help="hook Git che blocca i commit con nuovi problemi di sicurezza")
    hsub = h.add_subparsers(dest="hook_command", required=True)
    hi = hsub.add_parser("install")
    hi.add_argument("path", nargs="?", default=".")
    hi.add_argument("--fail-on", default="high", choices=[v.value for v in Severity])
    hi.add_argument("--force", action="store_true", help="sostituisce un hook pre-commit esistente")
    hi.set_defaults(func=cmd_hook)
    hu = hsub.add_parser("uninstall")
    hu.add_argument("path", nargs="?", default=".")
    hu.set_defaults(func=cmd_hook)

    i = sub.add_parser("init", help="crea un .tcv.toml di esempio nel progetto")
    i.add_argument("path", nargs="?", default=".")
    i.add_argument("--force", action="store_true")
    i.set_defaults(func=cmd_init)
    return p


def main(argv: list[str] | None = None) -> int:
    _configure_stdout()
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
