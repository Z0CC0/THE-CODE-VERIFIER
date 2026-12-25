"""Command line interface.

Two ways in, one code:
- the classic subcommands for people and CI: `tcv scan`, `tcv tools`, `tcv report`...
- the command system for an AI (see AGENTS.md): `tcv stato`, `tcv commands`,
  `tcv describe <comando>`, `tcv <area.azione> nome=valore`, `tcv run <file>`...
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from tcv import __version__, lingua
from tcv.lingua import LINGUE, tr
from tcv.models import Severity, ToolState
from tcv.tools.base import current_os

# Exit codes of `tcv scan`.
EXIT_OK, EXIT_GATE, EXIT_USAGE, EXIT_TOOL_ERROR = 0, 1, 2, 3
FAIL_ON_CHOICES = [v.value for v in Severity] + ["none"]


def _lista(value: str | None) -> list[str] | None:
    """Come _split, ma senza cambiare le maiuscole (nomi di immagini Docker)."""
    return [v.strip() for v in value.split(",") if v.strip()] if value else None


def _split(value: str | None) -> list[str] | None:
    return [v.strip().lower() for v in value.split(",") if v.strip()] if value else None


def _configure_stdout() -> None:
    # Windows consoles default to a legacy code page.
    for stream in (sys.stdout, sys.stderr):
        try:
            getattr(stream, "reconfigure")(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def tool_rows() -> list[dict]:
    from tcv.tools import all_tools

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
            "runs_project_code": t.runs_project_code,
            "cacheable": t.cacheable,
            "builtin": t.builtin,
            "license": t.license,
        })
    return rows


def cmd_tools(args) -> int:
    rows = tool_rows()
    if args.json:
        print(json.dumps(rows, indent=2, ensure_ascii=False))
        return 0
    print(f"THE CODE VERIFIER {__version__} - sistema: {current_os()}\n")
    for r in rows:
        print(f"{r['name']:<14} {r['state'].upper():<8} {r['description']}")
        if r["install"]:
            print(f"{'':<23} installa: {r['install']}")
        if r["note"]:
            print(f"{'':<23} nota: {r['note']}")
        if r["runs_project_code"]:
            print(f"{'':<23} esegue codice del progetto: saltato con --untrusted")
    return 0


FORMATS = ("json", "html", "sarif", "md", "pr", "review", "sbom", "dashboard", "vex", "txt", "pdf")
FILE_NAMES = {"json": "report.json", "html": "report.html", "sarif": "report.sarif", "md": "report.md",
              "pr": "report-pr.md", "review": "review.md", "sbom": "sbom.cdx.json", "dashboard": "dashboard.html",
              "vex": "report.openvex.json", "txt": "report.txt", "pdf": "report.pdf"}


def write_outputs(result, out_dir: Path, formats: list[str]) -> list[Path]:
    """Write the requested report files. Shared by `tcv scan`, `tcv report`
    and the command `scansioni.esegui`. With json (a scan) also report.txt and report.pdf (tcv.esporta)."""
    from tcv.esporta import con_documenti, write_pdf, write_txt
    from tcv.report import _atomic_write, write_html, write_json, write_markdown, write_markdown_pr
    from tcv.review import render_review_document
    from tcv.sarif import write_sarif
    from tcv.vex import write_vex

    def write_sbom_file(result, path):
        from tcv.deps import collect, fill_licenses, write_sbom
        from tcv.tools.tests_runner import project_python

        deps = collect(result.context)
        fill_licenses(deps, result.context, project_python(result.root, result.config.untrusted))
        if result.config.licenze_online:
            from tcv.deps import fill_licenses_online
            fill_licenses_online(deps)
        return write_sbom(path, deps, result.root.name, __version__, result.started)

    def write_dash(result, path):
        from tcv.history import write_dashboard
        return write_dashboard(result.root, path)

    def write_review(result, path):
        _atomic_write(path, render_review_document(result, result.source))
        return path

    writers = {"json": write_json, "html": write_html, "sarif": write_sarif, "md": write_markdown, "pr": write_markdown_pr,
               "review": write_review, "sbom": write_sbom_file, "dashboard": write_dash, "vex": write_vex,
               "txt": write_txt, "pdf": write_pdf}
    formats = con_documenti(formats)
    out_dir.mkdir(parents=True, exist_ok=True)
    return [writers[fmt](result, out_dir / FILE_NAMES[fmt]) for fmt in formats]


def _elenco_file(valore: str | None) -> list[str] | None:
    """`a.py,b.py` o `@elenco.txt` (un percorso per riga) -> elenco; None se non dato."""
    if not valore:
        return None
    if valore.startswith("@"):
        return [r.strip() for r in Path(valore[1:]).read_text(encoding="utf-8").splitlines() if r.strip()]
    return [v.strip() for v in valore.split(",") if v.strip()]


def _formats(value: str | None, default: list[str]) -> list[str]:
    formats = _split(value) or list(default)
    bad = [f for f in formats if f not in FORMATS]
    if bad:
        raise ValueError(f"formato sconosciuto {', '.join(bad)} (disponibili: {', '.join(FORMATS)})")
    return formats


def print_top(result, limit: int) -> None:
    from tcv.scoring import by_priority

    active = by_priority(result.active)
    if not active or limit <= 0:
        return
    print(f"\nDa guardare per primi ({min(limit, len(active))} di {len(active)}):")
    for f in active[:limit]:
        loc = f"{f.path}:{f.line}" if f.line else (f.path or "-")
        new = {"new": " nuovo", "tornato": " tornato"}.get(f.baseline or "", "")
        msg = " ".join(f.message.split())
        print(f"  [{f.severity.value}{new}] {loc}  {f.tool}/{f.rule_id}")
        print(f"      {msg[:150]}{'...' if len(msg) > 150 else ''}")


def cmd_scan(args) -> int:
    root = Path(args.path)
    if args.watch:
        return cmd_osserva(args)
    out_dir = Path(args.out) if args.out else root / "tcv-report"
    formats = _formati_scan(args)
    if formats is None:
        return EXIT_USAGE
    richiesti = _richiesti_scan(args)
    if richiesti is None:
        return EXIT_USAGE
    result = _esegui_scan(args, root)
    if result is None:
        return EXIT_USAGE
    _storico_scan(args, result)
    result.senza_percorsi = bool(getattr(args, "senza_percorsi", False))
    written = write_outputs(result, out_dir, formats)
    _stampa_scan(args, result, formats, written)
    return _esito_scan(args, result, richiesti)


def _formati_scan(args) -> list[str] | None:
    """I formati chiesti, con json sempre per primo (None: formato sconosciuto, errore gia' scritto)."""
    try:
        formats = _formats(args.format, ["json", "html"])
    except ValueError as exc:
        print(f"errore: {exc}", file=sys.stderr)
        return None
    if "json" not in formats:
        formats.insert(0, "json")  # always kept: it is the baseline for the next scan
    return formats


def _richiesti_scan(args) -> list[str] | None:
    """Gli strumenti di --require (None: nome sconosciuto, errore gia' scritto prima di cominciare)."""
    richiesti = _split(getattr(args, "require", None)) or []
    try:
        from tcv.engine import select_tools
        select_tools(richiesti, None)  # nomi sconosciuti: errore prima di cominciare
    except ValueError as exc:
        print(f"errore: --require: {exc}", file=sys.stderr)
        return None
    return richiesti


def _esegui_scan(args, root: Path):
    """La scansione, con l'avanzamento a schermo (None: errore gia' scritto)."""
    from tcv.engine import scan

    def progress(name, run_):
        if not args.quiet:
            print(f"  - {name:<14} {run_.state.value}", flush=True)

    if not args.quiet:
        print(f"Scansione di {root.resolve()}" + ("  (progetto non fidato)" if args.untrusted else ""))
    try:
        return scan(root, only=_split(args.only), skip=_split(args.skip), progress=progress,
                    jobs=args.jobs, baseline_path=Path(args.baseline) if args.baseline else None,
                    untrusted=args.untrusted, cache=args.cache, timeout=args.timeout,
                    changed=args.changed, staged=args.staged, files=_elenco_file(args.files),
                    verifica_segreti=args.verifica_segreti, immagini=_lista(args.immagini),
                    config_base=getattr(args, "config_base", None))
    except (ValueError, OSError) as exc:
        print(f"errore: {exc}", file=sys.stderr)
        return None


def _storico_scan(args, result) -> None:
    """Lo storico si aggiorna solo con una scansione completa."""
    if result.changed is not None:
        quali = "nell'area di stage" if args.staged else ("dell'elenco" if args.files else
                                                           f"cambiati rispetto a {args.changed}")
        print(f"Solo i file {quali}: {result.changed['files']} (storico non aggiornato: scansione parziale)")
    elif not args.no_history:
        from tcv.history import append, entry_for
        append(result.root, entry_for(result, __version__))


def _riga_strumento(r) -> str:
    line = f"  {r.name:<14} {r.state.value:<8} {r.found:>5} risultati"
    if r.state in (ToolState.FAILED, ToolState.MISSING) and r.detail:
        line += f"  ({r.detail[:120]})"
    elif r.detail and "dalla cache" in r.detail:
        line += "  (dalla cache)"
    return line


def _stampa_scan(args, result, formats: list[str], written: list[Path]) -> None:
    s = result.scores
    print()
    for r in result.runs:
        if r.state is ToolState.SKIPPED and not args.verbose:
            continue
        print(_riga_strumento(r))
    for w in result.warnings:
        print(f"Avviso: {w}")
    print(f"\nSicurezza: {s.security}/100   Probabili difetti: {s.quality}/100")
    print(f"Attivi: {len(result.active)}   Soppressi con motivo: {len(result.suppressed)}"
          + (f"   Collaudi, esempi, codice morto (non contano): {s.in_tests}" if s.in_tests else ""))
    if result.reviews_applied or "review" in formats:
        pending = sum(1 for f in result.active if not f.review)
        print(f"Revisione: {result.reviews_applied} verdetti applicati, {pending} risultati da rivedere")
    if result.baseline:
        b = result.baseline
        print(f"Rispetto al confronto: {b.new} nuovi, " + (f"{b.returned} tornati, " if b.returned else "")
              + f"{b.existing} gia presenti, {len(b.resolved)} risolti")
    gaps = result.coverage_gaps()
    if gaps:
        print(f"Attenzione: copertura incompleta ({len(gaps)} strumenti non installati o falliti)")
    if not args.quiet:
        print_top(result, args.top)
    print("\nReport: " + "\n        ".join(str(w) for w in written))


def _esito_scan(args, result, richiesti: list[str]) -> int:
    """Il codice d'uscita: gate di sicurezza, scadenze, strumenti richiesti, strumenti falliti."""
    from tcv.engine import gate_failures
    cfg = result.config
    fail_on = args.fail_on or cfg.gate_fail_on
    only_new = args.only_new or cfg.gate_only_new
    hits = gate_failures(result, fail_on, only_new)
    if hits:
        scope = "nuovi " if only_new and result.baseline else ""
        print(f"\n{len(hits)} risultati di sicurezza {scope}>= {fail_on}: esito NEGATIVO")
        return EXIT_GATE
    if _fuori_sla_scan(args, result):
        return EXIT_GATE
    return _strumenti_scan(args, result, richiesti)


def _fuori_sla_scan(args, result) -> bool:
    """Con --fail-on-sla (o [gate].fail_on_sla): i problemi oltre la scadenza, scritti; True se ce ne sono."""
    from tcv import eta
    chiesto = getattr(args, "fail_on_sla", False) or result.config.gate_fail_on_sla
    fuori = eta.fuori_sla(result.active) if chiesto else []
    if not fuori:
        return False
    print(f"\n{len(fuori)} problemi di sicurezza oltre la scadenza ([sla]): esito NEGATIVO")
    for f in fuori[:5]:
        print(f"  [{f.severity.value}] {f.path or '-'}:{f.line or ''} {f.tool}/{f.rule_id}: "
              f"{eta.frase_sla(f.scade_sla)}")
    return True


def _strumenti_scan(args, result, richiesti: list[str]) -> int:
    from tcv.non_fidati import requisiti_mancanti
    cfg = result.config
    mancanti = requisiti_mancanti(result.runs, richiesti or cfg.gate_require)
    if mancanti:
        print("\nStrumenti richiesti che non hanno girato: " + "; ".join(mancanti) + ": esito NEGATIVO")
        return EXIT_TOOL_ERROR
    if (args.fail_on_tool_error or cfg.gate_fail_on_tool_error) and result.failed_tools():
        names = ", ".join(r.name for r in result.failed_tools())
        print(f"\nStrumenti falliti: {names}: esito NEGATIVO (copertura incompleta)")
        return EXIT_TOOL_ERROR
    return EXIT_OK


def _dinamica(args, cid: str, params: dict) -> int:
    """tcv dast / tcv fuzz: lo stesso comando del registro, poi i risultati nel terminale."""
    from tcv.comandi import ErroreComando, ErroreDati, carica, commit, esegui

    try:
        ctx = carica(Path(args.progetto))
        res = esegui(ctx, cid, params)
    except (ErroreComando, ErroreDati) as exc:
        print(f"errore: {str(exc).split(': ', 1)[-1] if str(exc).startswith(cid) else exc}", file=sys.stderr)
        return EXIT_USAGE
    commit(ctx)
    print(res["text"])
    for f in (res.get("data") or {}).get("risultati") or []:
        print(f"  [{f.get('severity')}] {f.get('nome')}")
        print(f"      {' '.join(str(f.get('message') or '').split())[:200]}")
    return EXIT_OK


def cmd_dast(args) -> int:
    return _dinamica(args, "scansioni.dast", {"indirizzo": args.indirizzo, "minuti": args.minuti,
                                              "mostra": args.mostra})


def cmd_fuzz(args) -> int:
    params = {"funzione": args.funzione, "secondi": args.secondi, "ingresso": args.ingresso, "mostra": args.mostra}
    if args.attese:
        params["eccezioni_attese"] = args.attese
    return _dinamica(args, "scansioni.fuzz", params)


def cmd_api(args) -> int:
    params = {"schema": args.schema, "esempi": args.esempi, "minuti": args.minuti, "remoto": args.remoto,
              "mostra": args.mostra, "solo_lettura": args.solo_lettura}
    if args.indirizzo:
        params["indirizzo"] = args.indirizzo
    return _dinamica(args, "scansioni.api", params)


def cmd_osserva(args) -> int:
    """`tcv scan --watch`: riverifica i file toccati, con gli strumenti veloci, finche' non si ferma."""
    from tcv.osserva import INTERVALLO, osserva
    try:
        osserva(Path(args.path), _split(args.only), args.intervallo or INTERVALLO,
                stampa=lambda t: print(t, flush=True), untrusted=args.untrusted)
    except KeyboardInterrupt:
        print("\nFermato.")
    except (ValueError, OSError) as exc:
        print(f"errore: {exc}", file=sys.stderr)
        return EXIT_USAGE
    return EXIT_OK


def cmd_spiega(args) -> int:
    """`tcv spiega <id>`: un risultato dell'ultima verifica spiegato in italiano semplice."""
    return _registry_command("risultati.spiega", {"risultato": args.risultato}, Path(args.path))


def cmd_regola(args) -> int:
    """`tcv regola [id]`: la pagina di una regola, o l'elenco delle pagine."""
    from tcv import pagine
    if not args.regola:
        params = {k: v for k, v in (("strumento", args.strumento), ("cerca", args.cerca)) if v}
        return _registry_command("regole.list", params, Path.cwd())
    trovate = pagine.cerca(args.regola)
    if len(trovate) == 1:
        print(pagine.testo(trovate[0]))
        return EXIT_OK
    if trovate:
        print(f"Piu' pagine per {args.regola}: " + ", ".join(t["id"] for t in trovate) + " (scrivi strumento/regola)")
        return EXIT_USAGE
    simili = [pid for pid in pagine.tutte() if args.regola.lower() in pid.lower()][:10]
    print(f"errore: nessuna pagina per {args.regola}" + (f"; simili: {', '.join(simili)}" if simili else
                                                        "; elenco: tcv regola"), file=sys.stderr)
    return EXIT_USAGE


def cmd_confronta(args) -> int:
    """`tcv confronta <prima> [dopo]`: verifica due versioni e dice cosa e' peggiorato e cosa migliorato."""
    params: dict = {"prima": args.prima}
    if args.dopo:
        params["dopo"] = args.dopo
    if args.only:
        params["strumenti"] = args.only
    if args.fidato:
        params["fidato"] = True
    if args.out:
        params["cartella"] = str(Path(args.out).resolve())
    print(f"Confronto di {args.prima} con {args.dopo or 'HEAD'} (puo' durare minuti: due verifiche)...", flush=True)
    return _registry_command("scansioni.confronta", params, Path(args.path))


def cmd_notifiche(args) -> int:
    """`tcv notifiche ...`: la notifica su Telegram dei problemi gravi nuovi."""
    azione = args.notifiche_command or "mostra"
    if azione == "mostra":
        return _registry_command("notifiche.read", {}, Path.cwd())
    if azione == "prova":
        return _registry_command("notifiche.prova", {}, Path.cwd())
    if azione in ("accendi", "spegni"):
        return _registry_command("notifiche.cambia", {"attive": azione == "accendi"}, Path.cwd())
    if azione == "togli":
        return _registry_command("notifiche.cambia", {"togli": True}, Path.cwd())
    token = args.token
    if not token and sys.stdin.isatty():
        import getpass
        token = getpass.getpass("Token del bot (da @BotFather, non si vede mentre scrivi): ").strip()
    params = {"chat": args.chat, "attive": True}
    if token:
        params["token"] = token
    return _registry_command("notifiche.cambia", params, Path.cwd())


def _ask_once():
    """Una sola domanda per tutti gli strumenti, poi la stessa risposta per ognuno."""
    from tcv.setup import _ask
    risposta: list[bool] = []

    def conferma(domanda: str) -> bool:
        if not risposta:
            risposta.append(_ask("Installare gli strumenti mancanti utili a questo progetto?"))
        return risposta[0]
    return conferma


def cmd_verifica(args) -> int:
    from tcv.verifica import verifica

    root = Path(args.path)
    if not root.is_dir():
        print(f"errore: cartella non trovata: {root}", file=sys.stderr)
        return EXIT_USAGE
    print(f"Verifica di {root.resolve()}" + ("  (progetto non fidato)" if args.untrusted else ""))
    conferma = (lambda q: True) if args.yes else _ask_once()
    try:
        esito = verifica(root, installa_mancanti=not args.no_installa, conferma=conferma, claude=args.claude,
                         limite_claude=args.limit, untrusted=args.untrusted,
                         progress=lambda name, r: print(f"  - {name:<14} {r.state.value}", flush=True))
    except ValueError as exc:
        print(f"errore: {exc}", file=sys.stderr)
        return EXIT_USAGE
    for tool, come in esito.installati.items():
        print(f"  {tool}: {come}")
    _stampa_mancanti(esito.mancanti)
    result = esito.result
    assert result is not None  # verifica() lo riempie sempre
    _stampa_verifica(args, esito, result)
    return _esito_verifica(result)


def _stampa_mancanti(mancanti: list[str]) -> None:
    """Gli strumenti utili non installati: quelli che tcv setup installa, poi quelli da installare a mano."""
    if not mancanti:
        return
    from tcv import setup
    _, mano = setup.come_installare(mancanti)
    auto = [n for n in mancanti if n not in mano]
    if auto:
        print(f"\nStrumenti utili non installati: {', '.join(auto)} (tcv setup --only {','.join(auto)})")
    for nome, come in mano.items():
        print(f"{nome}: qui non si installa da solo; {come}".rstrip("; "))


def _stampa_verifica(args, esito, result) -> None:
    s = result.scores
    print(f"\nSicurezza: {s.security}/100   Probabili difetti: {s.quality}/100   "
          f"Attivi: {len(result.active)}   Soppressi con motivo: {len(result.suppressed)}"
          + (f"   Collaudi, esempi, codice morto (non contano): {s.in_tests}" if s.in_tests else ""))
    if result.baseline:
        b = result.baseline
        print(f"Rispetto alla verifica precedente: {b.new} nuovi, " + (f"{b.returned} tornati, " if b.returned else "")
              + f"{len(b.resolved)} risolti")
    if esito.revisione:
        print(f"Claude: {esito.revisione}")
    pending = sum(1 for f in result.active if not f.review)
    if pending and not args.claude:
        print(f"Da rivedere: {pending} (tcv review auto per chiederlo a Claude, oppure tcv-report/review.md)")
    print_top(result, args.top)
    print("\nReport: " + str(esito.report[1] if len(esito.report) > 1 else esito.report[0]))


def _esito_verifica(result) -> int:
    from tcv import eta
    from tcv.engine import gate_failures
    cfg = result.config
    hits = gate_failures(result, cfg.gate_fail_on, cfg.gate_only_new)
    if hits:
        print(f"\n{len(hits)} risultati di sicurezza >= {cfg.gate_fail_on}: esito NEGATIVO")
        return EXIT_GATE
    fuori = eta.fuori_sla(result.active) if cfg.gate_fail_on_sla else []
    if fuori:
        print(f"\n{len(fuori)} problemi di sicurezza oltre la scadenza ([sla]): esito NEGATIVO")
        return EXIT_GATE
    return EXIT_OK


def cmd_fix_ai(args, root: Path) -> int:
    """`tcv fix --ai`: stima, conferma, correzioni di Claude provate nella copia, diff, conferma, applica."""
    from tcv.comandi import ErroreComando, carica, commit, esegui
    from tcv.setup import _ask

    params: dict = {"limite": args.limit, "collaudi": args.collaudi, "non_fidato": args.untrusted}
    for chiave, valore in (("modello", args.model), ("sforzo", args.effort), ("risultati", args.risultati)):
        if valore:
            params[chiave] = valore
    try:
        ctx = carica(root)
        s = esegui(ctx, "correzioni.proponi_ai", {**params, "stima": True})
        if not s["data"].get("richieste"):
            print("Niente da far correggere a Claude: nessun problema confermato o grave con file e riga "
                  "(prima `tcv review auto`, oppure --risultati <id>).")
            return EXIT_OK
        print(s["text"].replace(": niente inviato", ""))
        locale = str(s["data"].get("modello", "")).startswith("locale:")
        print("Il codice di quei file resta sul PC: lo legge il modello locale." if locale else
              "Il codice di quei file va ad Anthropic (righe con segreti oscurate).")
        if args.dry_run:
            print("Niente inviato (--dry-run).")
            return EXIT_OK
        chi = "al modello locale" if locale else "a Claude"
        if not args.yes and not _ask(f"Chiedere le correzioni {chi}?"):
            print("Niente inviato.")
            return EXIT_OK
        res = esegui(ctx, "correzioni.proponi_ai", params)
        commit(ctx)
    except ErroreComando as exc:
        print(f"errore: {exc}", file=sys.stderr)
        return EXIT_USAGE
    for v in res["data"]["proposte"]:
        print(f"\n# {v['id']} {v['file']}: {v.get('spiegazione') or ''}")
        print(v["diff"])
        ver = v["verifica"]
        print(f"# prova: spariti {ver['spariti']} problemi, nessuno nuovo ({', '.join(ver['strumenti'])}); "
              f"collaudi: {ver['collaudi']}")
    print("\n" + res["text"])
    if not res["data"]["proposte"]:
        return EXIT_OK
    if not args.yes and not _ask("Applicare le correzioni provate?"):
        print("Niente modificato: restano in tcv-report/correzioni-ai.json (tcv exec correzioni.applica_ai).")
        return EXIT_OK
    return _registry_command("correzioni.applica_ai", {"correzioni": "tutte"}, root)


def cmd_fix(args) -> int:
    from tcv.correzioni import proponi

    root = Path(args.path).resolve()
    if not root.is_dir():
        print(f"errore: cartella non trovata: {root}", file=sys.stderr)
        return EXIT_USAGE
    if getattr(args, "ai", False):
        return cmd_fix_ai(args, root)
    pronto, ramo_prima = _ramo_di_partenza(args, root)
    if not pronto:
        return EXIT_USAGE
    tutte, note = proponi(root, regole=set(_split(args.only) or []) or None, untrusted=args.untrusted)
    for n in note:
        print(f"Non corretto: {n}")
    correzioni = [c for c in tutte if c.sicura]
    _stampa_da_scegliere(args, root, [c for c in tutte if not c.sicura])
    if not correzioni:
        print("Niente da correggere automaticamente.")
        return EXIT_OK
    _stampa_correzioni(root, correzioni)
    if args.dry_run:
        return EXIT_OK
    if not _conferma_fix(args, ramo_prima):
        print("Niente modificato.")
        return EXIT_OK
    return _applica_fix(root, correzioni, ramo_prima)


def _ramo_di_partenza(args, root: Path) -> tuple[bool, str | None]:
    """Con --pr: il ramo da cui si parte, controllato (False: errore gia' scritto)."""
    if not getattr(args, "pr", False):
        return True, None
    from tcv import pr
    try:
        return True, pr.controlla(root)
    except pr.ErrorePR as exc:
        print(f"errore: {exc}", file=sys.stderr)
        return False, None


def _stampa_da_scegliere(args, root: Path, da_scegliere: list) -> None:
    """Le correzioni che cambiano cio' che il codice fa in qualche caso: solo mostrate, si applicano per id."""
    if not da_scegliere:
        return
    from tcv.correzioni import diff
    print("\nDa scegliere una per una (cambiano cio' che il codice fa in qualche caso, non si applicano da qui):")
    for c in da_scegliere:
        print(f"# {c.id} {c.regola} {c.file}:{c.riga}: {c.motivo}")
        print(diff(root, [c]))
    solo = f" regole={','.join(_split(args.only) or [])}" if args.only else ""
    print(f"Per applicarne una: tcv exec correzioni.applica correzioni=<id>{solo} --data {root}\n")


def _stampa_correzioni(root: Path, correzioni: list) -> None:
    from tcv.correzioni import diff
    print(diff(root, correzioni))
    files = sorted({c.file for c in correzioni if not c.comando})
    comandi = sum(1 for c in correzioni if c.comando)
    print(f"\n{len(correzioni) - comandi} correzioni in {len(files)} file"
          + (f", poi {comandi} comandi (lockfile, git)." if comandi else "."))


def _conferma_fix(args, ramo_prima: str | None) -> bool:
    from tcv.setup import _ask
    domanda = "Applicare le correzioni in un ramo nuovo e aprire la pull request?" if ramo_prima else \
        "Applicare le correzioni?"
    return bool(args.yes or _ask(domanda))


def _applica_fix(root: Path, correzioni: list, ramo_prima: str | None) -> int:
    """Le correzioni nei file, poi i comandi; con --pr in un ramo nuovo e con la pull request."""
    from tcv import pr
    from tcv.correzioni import applica, esegui_comandi
    ramo = None
    if ramo_prima:
        try:
            ramo = pr.nuovo_ramo(root)
        except pr.ErrorePR as exc:
            print(f"errore: {exc}", file=sys.stderr)
            return EXIT_USAGE
    scritti = applica(root, correzioni)
    if scritti:
        print("Modificati: " + ", ".join(scritti))
    esiti = esegui_comandi(root, correzioni)
    for e in esiti:
        print(f"Comando: {e}")
    if ramo_prima and not _concludi_pr(root, ramo, ramo_prima, correzioni, esiti):
        return EXIT_USAGE
    return EXIT_USAGE if any(": errore " in e for e in esiti) else EXIT_OK


def _concludi_pr(root: Path, ramo, ramo_prima: str, correzioni: list, esiti: list[str]) -> bool:
    from tcv import pr
    titolo, corpo = pr.testi(correzioni, esiti)
    try:
        for e in pr.concludi(root, ramo, ramo_prima, titolo, corpo):
            print(e)
    except pr.ErrorePR as exc:
        print(f"errore: {exc} (le modifiche restano sul ramo {ramo})", file=sys.stderr)
        return False
    return True


def _parametri_progetti(azione: str, args) -> dict | None:
    """I parametri del comando progetti.<azione> presi dalla riga di comando (None: azione senza comando proprio)."""
    def presenti(*nomi):
        return {k: getattr(args, k) for k in nomi if getattr(args, k, None) not in (None, False, "")}
    tabella = {
        "elenco": lambda: {},
        "aggiungi": lambda: {"sorgente": args.sorgente, "non_fidato": args.untrusted,
                             **presenti("report_dentro", "nome")},
        "togli": lambda: {"progetto": args.progetto},
        "cambia": lambda: {"progetto": args.progetto,
                           **{k: getattr(args, k) for k in ("famiglia", "chat", "nome") if getattr(args, k) is not None}},
        "famiglie": lambda: {}, "rapporti": lambda: {}, "settimanale": lambda: {},
        "pianifica": lambda: presenti("ora", "togli", "prova"),
        "notte": lambda: presenti("tutto"),
        "verifica": lambda: presenti("progetto", "tutto"),
        "cruscotto": lambda: {},
    }
    fare = tabella.get(azione)
    return fare() if fare else None


def cmd_progetti(args) -> int:
    """`tcv progetti ...`: le stesse operazioni dei comandi progetti.*, per le persone."""
    import webbrowser

    from tcv import progetti

    azione = args.progetti_command
    params = _parametri_progetti(azione, args) or {}
    comando = {"elenco": "progetti.list"}.get(azione, f"progetti.{azione}")
    if azione not in ("verifica", "cruscotto", "notte"):
        return _registry_command(comando, params, Path.cwd())
    if azione == "notte":
        from datetime import datetime

        from tcv import comandi_rapporti
        comandi_rapporti.STAMPA = lambda t: print(t, flush=True)
        print(f"Giro dei progetti, {datetime.now().astimezone().strftime('%Y-%m-%d %H:%M')}", flush=True)
    code = _registry_command(comando, params, Path.cwd())
    path = progetti.cartella() / "cruscotto.html"
    if code == 0:
        print(f"Cruscotto: {path}")
        if getattr(args, "apri", False):
            webbrowser.open(path.as_uri())
    return code


def cmd_claude(args) -> int:
    from tcv import claude

    if args.claude_command == "mostra":
        print(claude.testo())
        return EXIT_OK
    if args.claude_command == "togli":
        tolta = claude.togli()
        print(f"Tolta la skill da {tolta}" if tolta else "Nessuna skill di THE CODE VERIFIER da togliere.")
        return EXIT_OK
    try:
        dest = claude.installa()
    except ValueError as exc:
        print(f"errore: {exc}", file=sys.stderr)
        return EXIT_USAGE
    print(f"Skill installata: {dest}")
    print("Dalla prossima sessione di Claude Code basta chiedere, per esempio: «verifica il progetto C:\\progetti\\bot»,")
    print("«verifica e correggi questo progetto», «controlla tutti i miei progetti».")
    return EXIT_OK


def cmd_ci(args) -> int:
    root = Path(args.path).resolve()
    if args.ci_command == "leggi":
        return _registry_command("ci.mostra", {}, root)
    if args.ci_command == "dependabot":
        return _registry_command("ci.dependabot", {}, root)
    params: dict = {"fail_on": args.fail_on} if args.fail_on else {}
    if args.runner:
        params["runner"] = args.runner
    if args.riutilizzabile:
        params["riutilizzabile"] = True
    code = _registry_command("ci.installa", params, root)
    if code == 0:
        print("Ora: git add .github/workflows/tcv.yml && git commit -m \"CI: THE CODE VERIFIER\" && git push")
    return code


def cmd_report(args) -> int:
    from tcv.engine import ScanResult

    src = Path(args.input)
    try:
        formats = _formats(args.format, ["html", "md"])
        data = json.loads(src.read_text(encoding="utf-8"))
        result = ScanResult.from_report(data)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"errore: {exc}", file=sys.stderr)
        return EXIT_USAGE
    if "sbom" in formats:
        print("errore: sbom richiede una scansione (legge le dipendenze dai file)", file=sys.stderr)
        return EXIT_USAGE
    out_dir = Path(args.out) if args.out else src.parent
    written = write_outputs(result, out_dir, formats)
    print("Report: " + "\n        ".join(str(w) for w in written))
    return EXIT_OK


def cmd_config(args) -> int:
    from tcv.config import ENV_VARS, load_config

    try:
        cfg = load_config(Path(args.path).resolve(), untrusted=args.untrusted)
    except ValueError as exc:
        print(f"errore: {exc}", file=sys.stderr)
        return EXIT_USAGE
    data = cfg.effective()
    if args.json:
        print(json.dumps(data, indent=2, ensure_ascii=False))
    else:
        print(f"File: {data['file'] or '(nessun .tcv.toml: valori predefiniti)'}")
        for section, values in data.items():
            if section in ("file", "warnings", "suppress", "plugin", "basi"):
                continue
            print(f"[{section}]")
            for k, v in values.items():
                print(f"  {k} = {json.dumps(v, ensure_ascii=False)}")
        if len(data["basi"]) > 1 or (data["basi"] and not data["file"]):
            print("Letti, dal piu' generale: " + " -> ".join(data["basi"]))
        print(f"[[suppress]]: {len(data['suppress'])} regole")
        for d in data["plugin"]:
            print(f"[[plugin]] {d['nome']}: {' '.join(d['comando'])} ({d['formato']})"
                  + ("  -- ignorato: progetto non fidato" if cfg.untrusted else ""))
        for w in data["warnings"]:
            print(f"Avviso: {w}")
        print("\nVariabili d'ambiente (prevalgono sul file): "
              + ", ".join(sorted(ENV_VARS)))
    return 1 if args.strict and data["warnings"] else 0


def cmd_attestato(args) -> int:
    params = {"nome": args.nome} if args.nome else {}
    return _registry_command("risultati.attestato", params, Path(args.path).resolve())


def cmd_finestra(args) -> int:
    """La finestra per una persona (`finestra/`, Rust e Slint): i suoi bottoni lanciano i comandi del registro."""
    from tcv import finestra
    if args.menu_start:
        return finestra.menu_start(Path(args.cartella) if args.cartella else None)
    return finestra.apri(attendi=args.attendi)


def cmd_dottore(args) -> int:
    """Diagnosi: dove stanno i file, cosa manca, se gli strumenti scaricati sono ancora quelli installati."""
    import shutil as _sh

    from tcv import download, luoghi
    print(f"THE CODE VERIFIER {__version__} (Python {sys.version.split()[0]}, {current_os()})")
    problemi = 0
    for nome, cartella in (("cartella di TCV", luoghi.base()), ("strumenti", luoghi.strumenti()),
                           ("progetti", luoghi.progetti()), ("cache", luoghi.cache())):
        try:
            cartella.mkdir(parents=True, exist_ok=True)
            prova = cartella / ".tcv-prova"
            prova.write_text("x", encoding="utf-8")
            prova.unlink()
            stato = "scrivibile"
        except OSError as exc:
            stato, problemi = f"NON scrivibile ({exc.__class__.__name__})", problemi + 1
        print(f"  {nome:<16} {cartella}  [{stato}]")
    if "TCV_HOME" not in os.environ and current_os() == "windows":
        print("  nota: dentro l'app di Claude AppData e' una copia privata; TCV_HOME sceglie una cartella normale")
    for prog in ("git", "python", "node", "java", "go", "cargo", "dotnet"):
        print(f"  {prog:<16} {'si' if _sh.which(prog) else 'no'}")
    righe = tool_rows()
    mancanti = [r["name"] for r in righe if r["state"] == "missing"]
    print(f"  strumenti        {sum(1 for r in righe if r['state'] == 'ok')} pronti, {len(mancanti)} mancanti"
          + (f" ({', '.join(mancanti[:8])}{' ...' if len(mancanti) > 8 else ''})" if mancanti else ""))
    integrita = download.verifica_integrita()
    alterati = [t for t, s in integrita.items() if s == "alterato"]
    for tool, stato in sorted(integrita.items()):
        if stato != "integro":
            print(f"  {tool:<16} {stato}")
    if alterati:
        problemi += 1
        print(f"  ATTENZIONE: {', '.join(alterati)} non sono piu' quelli scaricati: tcv setup --aggiorna li riscarica")
    if args.rete:
        try:
            nuovi = download.aggiornamenti()
        except Exception as exc:  # la rete puo' mancare: la diagnosi va avanti
            nuovi = {}
            print(f"  aggiornamenti    non controllati ({exc})")
        for tool, (ora, ultima) in sorted(nuovi.items()):
            print(f"  {tool:<16} {ora} -> {ultima} (tcv setup --aggiorna)")
        from tcv.runner import run
        res = run(["git", "ls-remote", "--tags", "https://github.com/Z0CC0/THE-CODE-VERIFIER.git"], timeout=60,
                  env={"GIT_TERMINAL_PROMPT": "0"})
        tag = sorted({ln.rsplit("/", 1)[-1].removesuffix("^{}") for ln in res.stdout.splitlines() if "refs/tags/v" in ln},
                     key=lambda v: [int(x) for x in v.lstrip("v").split(".") if x.isdigit()])
        if tag:
            print(f"  TCV              questa {__version__}, ultima pubblicata {tag[-1].lstrip('v')}")
    print("Tutto a posto." if not problemi else f"{problemi} problemi.")
    return 0 if not problemi else 1


def cmd_setup(args) -> int:
    from tcv.setup import execute, plan

    if getattr(args, "aggiorna", False):
        from tcv import download
        from tcv.setup import _ask as _chiedi
        nuovi = download.aggiornamenti()
        if not nuovi:
            print("Gli strumenti scaricati da TCV sono all'ultima versione.")
            return 0
        for tool, (ora, ultima) in sorted(nuovi.items()):
            perche = f"{ora} -> {ultima}" if ora != ultima else f"{ora} (si riscarica per registrare l'impronta)"
            if args.dry_run:
                print(f"  {tool:<14} {perche}")
                continue
            if not args.yes and not _chiedi(f"Aggiornare {tool}: {perche}?"):
                continue
            try:
                info = download.install(tool)
                print(f"  {tool:<14} aggiornato a {info['versione']} (impronta controllata)")
            except download.DownloadError as exc:
                print(f"  {tool:<14} errore: {exc}")
        return 0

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


def _registry_command(command: str, params: dict, data: Path) -> int:
    """Run one command of the registry and commit it: the classic subcommands
    that change data go through the same code as the AI commands."""
    from tcv.comandi import ErroreComando, carica, commit, esegui

    try:
        ctx = carica(data)
        res = esegui(ctx, command, params)
        commit(ctx)
    except ErroreComando as exc:
        print(f"errore: {exc}", file=sys.stderr)
        return EXIT_USAGE
    print(res["text"])
    return 0


def cmd_hook(args) -> int:
    root = Path(args.path)
    if args.hook_command == "uninstall":
        return _registry_command("settings.rimuovi_hook", {}, root)
    code = _registry_command("settings.installa_hook", {"soglia": args.fail_on, "forza": args.force}, root)
    if code == 0:
        print("Per confrontare solo i problemi nuovi, tenere un report in tcv-report/report.json (tcv scan .).")
    return code


def cmd_init(args) -> int:
    from tcv.config import CONFIG_FILENAME

    target = Path(args.path) / CONFIG_FILENAME
    if target.exists() and not args.force:
        print(f"{target} esiste gia (usa --force per sovrascriverlo)", file=sys.stderr)
        return EXIT_USAGE
    return _registry_command("settings.crea", {"sovrascrivi": bool(args.force)}, Path(args.path))


def cmd_review_apply(args) -> int:
    code = _registry_command("verdetti.importa", {"file": str(Path(args.verdicts).resolve())},
                             Path(args.project))
    if code == 0:
        print("Rilanciare `tcv scan` per vedere il report con i verdetti applicati.")
    return code


def cmd_chiedi(args) -> int:
    params = {"domanda": args.domanda, "stima": args.estimate}
    for chiave, valore in (("modello", args.model), ("sforzo", args.effort)):
        if valore:
            params[chiave] = valore
    return _registry_command("risultati.chiedi", params, Path(args.progetto))


def cmd_review_auto(args) -> int:
    params = {"limite": args.limit, "gravita": args.min_severity, "sforzo": args.effort,
              "paralleli": args.jobs, "stima": args.estimate, "batch": args.batch, "nuovi": args.nuovi}
    if args.attendi:
        params["attendi"] = args.attendi
    for chiave, valore in (("strumento", args.tool), ("percorso", args.path_prefix), ("modello", args.model)):
        if valore:
            params[chiave] = valore
    code = _registry_command("verdetti.automatici", params, Path(args.project))
    if code == 0 and not args.estimate:
        print("Rilanciare `tcv scan` (o `tcv report tcv-report/report.json`) per vedere i verdetti nel report.")
    return code


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="tcv",
        description="THE CODE VERIFIER: analisi statica con filtro del rumore basato sul contesto. "
                    "Per un'AI: tcv stato, tcv commands (vedi AGENTS.md).",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("--lang", choices=LINGUE, help=tr("lingua dei messaggi: it (predefinita) o en; "
                                                     "anche TCV_LANG o [generale] lingua nel .tcv.toml"))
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
    s.add_argument("--fail-on", choices=FAIL_ON_CHOICES,
                   help="esci con codice 1 se ci sono risultati di sicurezza di questa gravita' o superiore")
    s.add_argument("--only-new", action="store_true",
                   help="con --baseline, --fail-on considera solo i risultati nuovi")
    s.add_argument("--fail-on-tool-error", action="store_true",
                   help="esci con codice 3 se uno strumento non riesce a girare")
    s.add_argument("--fail-on-sla", action="store_true",
                   help="esci con codice 1 se un problema di sicurezza e' oltre la sua scadenza ([sla] in .tcv.toml)")
    s.add_argument("--require", metavar="STRUMENTI",
                   help="esci con codice 3 se uno di questi strumenti (separati da virgola) non gira davvero: "
                        "mancante, fallito o saltato")
    s.add_argument("--config-base", metavar="RIF_O_FILE",
                   help="con --untrusted: la configurazione, i commenti tcv: ignore e i verdetti validi vengono da "
                        "questo riferimento git (es. il ramo di destinazione) o da questo file .tcv.toml")
    which = s.add_mutually_exclusive_group()
    which.add_argument("--changed", nargs="?", const="HEAD", metavar="RIF",
                       help="solo i file cambiati: senza valore le modifiche non ancora committate, con un ramo o "
                            "un commit (es. origin/main) tutto cio' che e' cambiato da li'")
    which.add_argument("--staged", action="store_true",
                       help="solo i file nell'area di stage (quelli del prossimo commit)")
    which.add_argument("--files", metavar="ELENCO",
                       help="solo questi file: separati da virgola, oppure @file con un percorso per riga")
    s.add_argument("--untrusted", action="store_true",
                   help="progetto non fidato: non esegue strumenti che lanciano codice del progetto; configurazione, "
                        "commenti tcv: ignore e verdetti dal ramo di destinazione (--config-base o --changed), non "
                        "da quelli del repository")
    s.add_argument("--verifica-segreti", action="store_true",
                   help="trufflehog chiede ai servizi se i segreti trovati funzionano ancora (manda loro i "
                        "segreti; mai con --untrusted)")
    s.add_argument("--immagini", metavar="NOMI",
                   help="immagini Docker gia' costruite da analizzare con trivy image, separate da virgola "
                        "(serve Docker)")
    cache = s.add_mutually_exclusive_group()
    cache.add_argument("--cache", dest="cache", action="store_true", default=None,
                       help="riusa i risultati degli strumenti se nessun file e' cambiato")
    cache.add_argument("--no-cache", dest="cache", action="store_false")
    s.add_argument("--timeout", type=int, help="secondi massimi per ogni strumento (default 1800)")
    s.add_argument("--jobs", type=int, help="strumenti eseguiti in parallelo (default: fino a 4)")
    s.add_argument("--top", type=int, default=10, help="risultati da mostrare nel terminale (default 10)")
    s.add_argument("--no-history", action="store_true",
                   help="non registrare questa scansione in .tcv-history.jsonl")
    s.add_argument("--senza-percorsi", action="store_true",
                   help="report da dare ad altri: senza i percorsi assoluti delle cartelle (root in report.json, "
                        "originalUriBaseIds nel SARIF)")
    s.add_argument("--quiet", action="store_true")
    s.add_argument("--verbose", action="store_true", help="mostra anche gli strumenti saltati")
    s.add_argument("--watch", action="store_true",
                   help="resta acceso e riverifica i file man mano che cambiano (solo gli strumenti veloci e solo i "
                        "file toccati; Ctrl+C per fermare)")
    s.add_argument("--intervallo", type=float, help="con --watch: secondi tra un controllo e l'altro (default 2)")
    s.set_defaults(func=cmd_scan)

    sp = sub.add_parser("spiega", help="un risultato dell'ultima verifica spiegato in italiano semplice")
    sp.add_argument("risultato", help="id del risultato (bastano i primi 8 caratteri)")
    sp.add_argument("path", nargs="?", default=".", help="il progetto (default: la cartella corrente)")
    sp.set_defaults(func=cmd_spiega)

    rg = sub.add_parser("regola", help="la pagina di una regola: cosa significa, esempio sbagliato e corretto")
    rg.add_argument("regola", nargs="?", help="strumento/regola o solo la regola (es. B608); senza: l'elenco")
    rg.add_argument("--strumento", help="nell'elenco: solo le regole di questo strumento")
    rg.add_argument("--cerca", help="nell'elenco: parole da cercare")
    rg.set_defaults(func=cmd_regola)

    cf = sub.add_parser("confronta", help="verifica due versioni (tag, commit o cartelle) e dice cosa e' peggiorato "
                                          "e cosa migliorato")
    cf.add_argument("prima", help="tag, commit o ramo di partenza, oppure una cartella")
    cf.add_argument("dopo", nargs="?", help="la versione da confrontare (default: HEAD)")
    cf.add_argument("--path", default=".", help="il progetto (default: la cartella corrente)")
    cf.add_argument("--only", help="solo questi strumenti, es. bandit,secrets")
    cf.add_argument("--fidato", action="store_true", help="lascia girare gli strumenti che eseguono codice del progetto")
    cf.add_argument("--out", help="cartella del confronto (default: <path>/tcv-report)")
    cf.set_defaults(func=cmd_confronta)

    nt = sub.add_parser("notifiche", help="notifica su Telegram dei problemi gravi nuovi (solo se configurata)")
    nts = nt.add_subparsers(dest="notifiche_command")
    nts.add_parser("mostra", help="se e' configurata (il token non si mostra)")
    ntg = nts.add_parser("telegram", help="configura il bot e la chat")
    ntg.add_argument("--chat", required=True, help="numero della chat o @canale")
    ntg.add_argument("--token", help="token del bot (se manca, lo chiede senza mostrarlo)")
    for nome, aiuto in (("accendi", "riaccende le notifiche"), ("spegni", "spegne le notifiche (la configurazione "
                                                                          "resta)"),
                        ("togli", "cancella la configurazione"), ("prova", "manda un messaggio di prova")):
        nts.add_parser(nome, help=aiuto)
    nt.set_defaults(func=cmd_notifiche)

    v = sub.add_parser("verifica", help="tutto in un comando: strumenti mancanti, scansione, confronto, "
                                        "revisione con Claude (con --claude) e i problemi da guardare")
    v.add_argument("path", nargs="?", default=".")
    v.add_argument("--yes", action="store_true", help="installa gli strumenti mancanti senza chiedere")
    v.add_argument("--no-installa", action="store_true", help="non proporre di installare gli strumenti mancanti")
    v.add_argument("--claude", action="store_true",
                   help="fa giudicare a Claude i risultati da rivedere (codice inviato ad Anthropic, costa)")
    v.add_argument("--limit", type=int, default=30, help="con --claude: risultati al massimo (default 30)")
    v.add_argument("--untrusted", action="store_true", help="progetto non fidato: non esegue il suo codice")
    v.add_argument("--top", type=int, default=10, help="problemi da mostrare (default 10)")
    v.set_defaults(func=cmd_verifica)

    fx = sub.add_parser("fix", help="corregge da solo cio' che ha una sola soluzione sicura (azioni GitHub, "
                                    "requisiti e immagini Docker senza versione), dopo aver mostrato le modifiche")
    fx.add_argument("path", nargs="?", default=".")
    fx.add_argument("--only", help="solo queste regole, separate da virgola (elenco: tcv describe correzioni.list)")
    fx.add_argument("--yes", action="store_true", help="applica senza chiedere")
    fx.add_argument("--dry-run", action="store_true", help="mostra le modifiche e non tocca niente")
    fx.add_argument("--pr", action="store_true", help="le correzioni in un ramo nuovo con commit, push e pull request "
                                                     "(serve una cartella senza modifiche non salvate)")
    fx.add_argument("--ai", action="store_true",
                    help="correzioni scritte da Claude per i problemi confermati o gravi, provate in una copia del "
                         "progetto prima di proporle (manda il codice di quei file ad Anthropic; chiede conferma)")
    fx.add_argument("--risultati", help="con --ai: solo questi risultati (id o inizio, separati da virgola)")
    fx.add_argument("--limit", type=int, default=5, help="con --ai: problemi al massimo (default 5)")
    fx.add_argument("--collaudi", action="store_true",
                    help="con --ai: lancia i collaudi del progetto nella copia, prima e dopo ogni correzione")
    fx.add_argument("--untrusted", action="store_true",
                    help="progetto non fidato: niente correzioni che eseguono il suo codice (clippy, eslint con la sua "
                         "configurazione); con --ai la prova non esegue codice del progetto")
    fx.add_argument("--model", help="con --ai: modello Claude (default claude-opus-5-6)")
    fx.add_argument("--effort", choices=["low", "medium", "high", "xhigh", "max"], help="con --ai: default high")
    fx.set_defaults(func=cmd_fix)

    pg = sub.add_parser("progetti", help="tutti i progetti in un posto: elenco, verifica di tutti, cruscotto")
    pgs = pg.add_subparsers(dest="progetti_command", required=True)
    pgs.add_parser("elenco", help="i progetti seguiti, dal piu' a rischio").set_defaults(func=cmd_progetti)
    pa = pgs.add_parser("aggiungi", help="aggiunge una cartella o github:proprietario/nome")
    pa.add_argument("sorgente")
    pa.add_argument("--nome")
    pa.add_argument("--untrusted", action="store_true", help="verificalo senza eseguire il suo codice")
    pa.add_argument("--report-dentro", action="store_true",
                    help="per una cartella: report e storico nel progetto (di solito stanno nella cartella di TCV)")
    pa.set_defaults(func=cmd_progetti)
    pt = pgs.add_parser("togli", help="toglie un progetto dall'elenco (i file restano)")
    pt.add_argument("progetto")
    pt.set_defaults(func=cmd_progetti)
    for nome, aiuto in (("verifica", "verifica tutti i progetti (o uno) e aggiorna il cruscotto"),
                        ("cruscotto", "riscrive il cruscotto dai report che ci sono")):
        px = pgs.add_parser(nome, help=aiuto)
        if nome == "verifica":
            px.add_argument("progetto", nargs="?")
            px.add_argument("--tutto", action="store_true",
                            help="riverifica anche i progetti invariati (stesso commit, verificati da poco)")
        px.add_argument("--apri", action="store_true", help="apre il cruscotto nel browser")
        px.set_defaults(func=cmd_progetti)
    pc = pgs.add_parser("cambia", help="famiglia, chat dei rapporti o nome di un progetto")
    pc.add_argument("progetto")
    pc.add_argument("--famiglia", help="nome della famiglia; - = nessuna; auto = dedotta dal nome")
    pc.add_argument("--chat", help="la chat a cui inoltrare i suoi rapporti")
    pc.add_argument("--nome", help="nome da mostrare")
    pc.set_defaults(func=cmd_progetti)
    pgs.add_parser("famiglie", help="le famiglie di progetti con il punteggio d'insieme").set_defaults(func=cmd_progetti)
    pn = pgs.add_parser("notte", help="il giro di ogni notte: verifica tutti i progetti, riprende quello rimasto a meta'")
    pn.add_argument("--tutto", action="store_true", help="rifa' anche un giro finito da poco")
    pn.set_defaults(func=cmd_progetti)
    pp = pgs.add_parser("pianifica", help="crea o toglie l'attivita' di Windows che lancia il giro ogni notte")
    pp.add_argument("--ora", help="HH:MM (default 03:00)")
    pp.add_argument("--togli", action="store_true", help="toglie l'attivita'")
    pp.add_argument("--prova", action="store_true", help="mostra il comando che lancerebbe e non cambia niente")
    pp.set_defaults(func=cmd_progetti)
    pgs.add_parser("settimanale", help="scrive adesso il rapporto della settimana").set_defaults(func=cmd_progetti)
    pgs.add_parser("rapporti", help="i rapporti pronti da inoltrare alle chat dei progetti").set_defaults(
        func=cmd_progetti)

    cl = sub.add_parser("claude", help="rende TCV usabile da Claude Code in ogni sessione (skill the-code-verifier)")
    cls = cl.add_subparsers(dest="claude_command", required=True)
    cls.add_parser("installa", help="copia la skill nelle skill di Claude Code dell'utente").set_defaults(func=cmd_claude)
    cls.add_parser("togli", help="toglie la skill").set_defaults(func=cmd_claude)
    cls.add_parser("mostra", help="stampa la skill che verrebbe installata").set_defaults(func=cmd_claude)

    ci_p = sub.add_parser("ci", help="TCV nella CI di GitHub del progetto (.github/workflows/tcv.yml)")
    cis = ci_p.add_subparsers(dest="ci_command", required=True)
    ci_i = cis.add_parser("installa", help="scrive o aggiorna .github/workflows/tcv.yml")
    ci_i.add_argument("path", nargs="?", default=".")
    ci_i.add_argument("--fail-on", choices=["critical", "high", "medium", "low"],
                      help="gravita' di sicurezza che fa fallire il job (default: mai)")
    ci_i.add_argument("--runner", help="github (default), self-hosted o etichette separate da virgola")
    ci_i.add_argument("--riutilizzabile", action="store_true", help="chiama il workflow riutilizzabile di TCV")
    ci_i.set_defaults(func=cmd_ci)
    ci_d = cis.add_parser("dependabot", help="scrive .github/dependabot.yml per gli ecosistemi del progetto")
    ci_d.add_argument("path", nargs="?", default=".")
    ci_d.set_defaults(func=cmd_ci)
    ci_l = cis.add_parser("leggi", help="dice se c'e' e di che versione e'")
    ci_l.add_argument("path", nargs="?", default=".")
    ci_l.set_defaults(func=cmd_ci)

    da = sub.add_parser("dast", help="prova dal vivo un sito o un'app web con ZAP baseline (passiva, serve Docker); "
                                     "gli avvisi entrano nel report")
    da.add_argument("indirizzo", help="es. http://localhost:3000 (solo siti propri)")
    da.add_argument("--progetto", default=".", help="cartella del progetto, dove sta tcv-report (default: .)")
    da.add_argument("--minuti", type=int, default=1, help="minuti di visita delle pagine (default 1)")
    da.add_argument("--mostra", action="store_true", help="mostra il comando docker senza lanciarlo")
    da.set_defaults(func=cmd_dast)

    fz = sub.add_parser("fuzz", help="prova una funzione Python di lettura dati con atheris (esegue il codice "
                                     "del progetto; non su Windows)")
    fz.add_argument("funzione", help="modulo:funzione, es. mioprogetto.lettore:leggi")
    fz.add_argument("--progetto", default=".", help="cartella del progetto (default: .)")
    fz.add_argument("--secondi", type=int, default=60, help="durata della prova (default 60)")
    fz.add_argument("--ingresso", choices=["testo", "bytes"], default="testo", help="cosa riceve la funzione")
    fz.add_argument("--attese", help="eccezioni previste per un dato sbagliato (default ValueError)")
    fz.add_argument("--mostra", action="store_true", help="mostra il comando senza lanciarlo")
    fz.set_defaults(func=cmd_fuzz)

    ap = sub.add_parser("api", help="prova un'API gia' avviata dal suo schema OpenAPI con Schemathesis (le richieste "
                                    "possono scrivere dati: solo app proprie in prova)")
    ap.add_argument("schema", help="indirizzo dello schema (es. http://127.0.0.1:8000/openapi.json) o file nel progetto")
    ap.add_argument("--indirizzo", help="indirizzo dell'API, se lo schema e' un file")
    ap.add_argument("--progetto", default=".", help="cartella del progetto (default: .)")
    ap.add_argument("--esempi", type=int, default=50, help="richieste per operazione (default 50)")
    ap.add_argument("--minuti", type=int, default=5, help="tempo massimo (default 5)")
    ap.add_argument("--remoto", action="store_true", help="permette un indirizzo che non e' questo computer")
    ap.add_argument("--solo-lettura", action="store_true",
                    help="solo richieste GET: nessuna prova puo' creare, cambiare o cancellare dati")
    ap.add_argument("--mostra", action="store_true", help="mostra il comando senza lanciarlo")
    ap.set_defaults(func=cmd_api)

    rp = sub.add_parser("report", help="riscrive un report.json in altri formati, senza rifare la scansione")
    rp.add_argument("input", help="report.json")
    rp.add_argument("--format", help="formati: html, md, sarif, review, json, dashboard, vex (default: html,md)")
    rp.add_argument("--out", help="cartella di output (default: quella del report.json)")
    rp.set_defaults(func=cmd_report)

    c = sub.add_parser("config", help="mostra la configurazione effettiva e le chiavi sconosciute")
    c.add_argument("path", nargs="?", default=".")
    c.add_argument("--json", action="store_true")
    c.add_argument("--untrusted", action="store_true")
    c.add_argument("--strict", action="store_true", help="esci con codice 1 se ci sono avvisi")
    c.set_defaults(func=cmd_config)

    r = sub.add_parser("review", help="revisione assistita dei risultati")
    rsub = r.add_subparsers(dest="review_command", required=True)
    ra = rsub.add_parser("apply", help="salva nel progetto i verdetti di un file JSON")
    ra.add_argument("verdicts", help="file JSON con la lista 'reviews'")
    ra.add_argument("--project", default=".", help="cartella del progetto (default: .)")
    ra.set_defaults(func=cmd_review_apply)
    rv = rsub.add_parser("auto", help="chiede a Claude un verdetto per i risultati da rivedere (codice inviato "
                                      "ad Anthropic; serve ANTHROPIC_API_KEY)")
    rv.add_argument("project", nargs="?", default=".", help="cartella del progetto (default: .)")
    rv.add_argument("--limit", type=int, default=30, help="risultati al massimo, dai piu' urgenti (0 = tutti)")
    rv.add_argument("--min-severity", default="medium", choices=[v.value for v in Severity],
                    help="gravita' minima (default medium)")
    rv.add_argument("--tool", help="solo i risultati di questo strumento")
    rv.add_argument("--path-prefix", help="solo i file che cominciano cosi', es. src/")
    rv.add_argument("--nuovi", action="store_true", help="solo i risultati nuovi rispetto alla scansione prima")
    rv.add_argument("--batch", action="store_true",
                    help="Batch API: meta' prezzo, risposte entro 24 ore (rilanciare il comando per ritirarle)")
    rv.add_argument("--attendi", type=int, default=0, metavar="MINUTI",
                    help="con --batch: minuti massimi da aspettare le risposte")
    rv.add_argument("--model", help="modello Claude (default claude-opus-5-6)")
    rv.add_argument("--effort", default="high", choices=["low", "medium", "high", "xhigh", "max"])
    rv.add_argument("--jobs", type=int, default=4, help="richieste contemporanee")
    rv.add_argument("--estimate", action="store_true", help="mostra cosa verrebbe inviato e il costo stimato")
    rv.set_defaults(func=cmd_review_auto)

    ch = sub.add_parser("chiedi", help="una domanda in italiano sui risultati, con la risposta di Claude (dati del "
                                       "report inviati ad Anthropic; serve ANTHROPIC_API_KEY)")
    ch.add_argument("domanda", help="es. \"quali problemi gravi ci sono nei file di rete?\"")
    ch.add_argument("--progetto", default=".", help="cartella del progetto (default: .)")
    ch.add_argument("--model", help="modello Claude (default claude-opus-5-6)")
    ch.add_argument("--effort", choices=["low", "medium", "high", "xhigh", "max"], help="default medium")
    ch.add_argument("--estimate", action="store_true", help="dice quanto costerebbe, senza inviare niente")
    ch.set_defaults(func=cmd_chiedi)

    st = sub.add_parser("setup", help="installa gli strumenti mancanti (chiede conferma per ognuno)")
    st.add_argument("--only", help="solo questi strumenti, es. gitleaks,trivy")
    st.add_argument("--yes", action="store_true", help="installa senza chiedere conferma")
    st.add_argument("--dry-run", action="store_true", help="mostra i comandi senza eseguirli")
    st.add_argument("--aggiorna", action="store_true",
                    help="aggiorna gli strumenti scaricati da TCV che hanno una versione nuova")
    st.set_defaults(func=cmd_setup)

    at = sub.add_parser("attestato", help="attestato di verifica da stampare (dall'ultima verifica)")
    at.add_argument("path", nargs="?", default=".")
    at.add_argument("--nome", help="nome del programma da mostrare")
    at.set_defaults(func=cmd_attestato)

    dt = sub.add_parser("dottore", help="controlla che TCV sia a posto: cartelle, strumenti, impronte, versione")
    dt.add_argument("--rete", action="store_true", help="controlla anche le versioni nuove (usa la rete)")
    dt.set_defaults(func=cmd_dottore)

    fn = sub.add_parser("finestra", help="apre la finestra (cruscotto, verifica, risultati, correzioni, "
                                         "impostazioni): fa gli stessi comandi del terminale")
    fn.add_argument("--menu-start", action="store_true",
                    help="mette \"THE CODE VERIFIER\" nel menu Start di Windows (un collegamento alla finestra)")
    fn.add_argument("--cartella", help=argparse.SUPPRESS)  # per i collaudi: dove scrivere il collegamento
    fn.add_argument("--attendi", action="store_true", help="resta in attesa finche' la finestra non si chiude")
    fn.set_defaults(func=cmd_finestra)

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


CLASSIC = ("tools", "scan", "verifica", "fix", "progetti", "claude", "ci", "dottore", "attestato", "report", "config",
           "review", "setup", "finestra", "dashboard", "hook", "init", "dast", "fuzz", "api", "chiedi", "spiega", "regola",
           "confronta", "notifiche")
_WITH_VALUE = ("--data", "--fields", "--limit", "--after", "--campi", "--limite", "--dopo", "--params", "--params-file")


def _is_command_system(argv: list[str]) -> bool:
    """The first word that is not an option (or an option's value) decides:
    a classic subcommand goes to argparse, anything else to the command system
    (a verb, an `area.azione`, or an error in the command system's format)."""
    skip = False
    for a in argv:
        if skip:
            skip = False
            continue
        if a in _WITH_VALUE:
            skip = True
            continue
        if a.startswith("-"):
            continue
        return a not in CLASSIC
    return any(a.split("=")[0] in _WITH_VALUE + ("--json", "--dry-run", "--full") for a in argv)


def main(argv: list[str] | None = None) -> int:
    _configure_stdout()
    argv = list(sys.argv[1:] if argv is None else argv)
    lingua.imposta(None)
    lingua.imposta_da_config(None)
    try:
        argv = lingua.da_argv(argv)
    except ValueError as exc:
        print(f"tcv: {exc}", file=sys.stderr)
        return EXIT_USAGE
    lingua.da_cartella(os.getcwd())
    # Regola 140 di THE COMMAND: dal lanciatore (che imposta TCV_TERMINALE), senza argomenti e' E8;
    # `tcv` installato con pip, senza argomenti, mostra l'aiuto di sempre.
    if _is_command_system(argv) or (not argv and os.environ.get("TCV_TERMINALE")):
        from tcv.comandi_cli import main as comandi_main
        return comandi_main(argv)
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
