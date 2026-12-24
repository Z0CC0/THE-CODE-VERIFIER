"""Prove sul programma in funzione, solo su richiesta: DAST con ZAP baseline e fuzzing leggero con atheris.

Non fanno parte di una scansione normale: si lanciano con un comando apposta (`tcv dast`, `tcv fuzz`,
`scansioni.dast`, `scansioni.fuzz`) e i loro risultati entrano nel report gia' scritto, al posto di quelli
della volta prima dello stesso tipo (gli altri restano).

- ZAP baseline (passiva): l'immagine Docker ufficiale di ZAP visita l'indirizzo dato dalla persona e guarda le
  risposte (intestazioni di sicurezza, cookie, errori che rivelano troppo...) senza attaccare. Serve Docker.
- atheris: prova una funzione Python di lettura dati (un parser) con ingressi costruiti apposta per N secondi,
  in un processo separato. ESEGUE il codice del progetto: mai per un progetto non fidato. atheris non gira su
  Windows.
"""

from __future__ import annotations

import html
import os
import re
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from tcv.models import Category, Finding, Severity, ToolRun, ToolState
from tcv.runner import first_line, run, which

IMMAGINE_ZAP = "ghcr.io/zaproxy/zaproxy:stable"
MAX_CASO = 64 * 1024          # byte del caso che fa cadere la funzione copiati nel report
SECONDI_MAX = 3600


class ErroreDinamica(Exception):
    """La prova non si puo' fare (Docker o atheris mancanti, Windows, progetto non fidato, valore sbagliato)."""


def _windows() -> bool:
    return sys.platform.startswith("win")


# ---------------------------------------------------------------- ZAP (DAST)
def controlla_indirizzo(indirizzo: str) -> str:
    """Solo http/https con un nome di host, niente spazi ne' '-' iniziale (diventa un argomento di ZAP)."""
    parti = urlsplit(indirizzo.strip())
    if parti.scheme not in ("http", "https") or not parti.hostname or re.search(r"\s", indirizzo) \
            or indirizzo.startswith("-"):
        raise ErroreDinamica(f"indirizzo non valido {indirizzo!r}: serve un indirizzo http:// o https:// completo")
    return indirizzo.strip()


def per_docker(indirizzo: str) -> tuple[str, bool]:
    """Dentro il container 'localhost' e' il container stesso: il computer si raggiunge come
    host.docker.internal. Restituisce l'indirizzo da dare a ZAP e se serve l'host in piu'."""
    parti = urlsplit(indirizzo)
    if parti.hostname in ("localhost", "127.0.0.1", "::1", "0.0.0.0"):  # tcv: ignore[B104] confronto di nomi, nessun ascolto
        porta = f":{parti.port}" if parti.port else ""
        return urlunsplit((parti.scheme, f"host.docker.internal{porta}", parti.path, parti.query, "")), True
    return indirizzo, False


def comando_zap(docker: str, indirizzo: str, cartella: Path, minuti: int) -> list[str]:
    bersaglio, locale = per_docker(indirizzo)
    cmd = [docker, "run", "--rm", "-v", f"{cartella}:/zap/wrk/:rw"]
    if locale:
        cmd.append("--add-host=host.docker.internal:host-gateway")
    return cmd + [IMMAGINE_ZAP, "zap-baseline.py", "-t", bersaglio, "-J", "zap.json", "-I", "-m", str(minuti)]


def _pulito(testo: str, limite: int = 220) -> str:
    """Testo di ZAP (HTML) in una riga."""
    t = " ".join(html.unescape(re.sub(r"<[^>]+>", " ", testo or "")).split())
    return t if len(t) <= limite else t[:limite - 3].rstrip() + "..."


_RISCHIO = {"3": Severity.HIGH, "2": Severity.MEDIUM, "1": Severity.LOW, "0": Severity.INFO}
_FIDUCIA = {"1": "low", "2": "medium", "3": "high", "4": "high"}


def parse_zap(testo: str, indirizzo: str) -> list[Finding]:
    import json
    try:
        dati = json.loads(testo or "{}")
    except json.JSONDecodeError as exc:
        raise ErroreDinamica(f"il report di ZAP non e' JSON: {exc}") from None
    out = []
    for sito in dati.get("site") or []:
        for a in sito.get("alerts") or []:
            if str(a.get("confidence")) == "0":  # ZAP stesso lo ritiene un falso positivo
                continue
            istanze = a.get("instances") or []
            esempio = next((str(i.get("uri")) for i in istanze if i.get("uri")), indirizzo)
            nome = _pulito(str(a.get("alert") or a.get("name") or "avviso di ZAP"), 120)
            quanti = int(a.get("count") or len(istanze) or 1)
            rimedio = _pulito(str(a.get("solution") or ""))
            cwe = str(a.get("cweid") or "")
            out.append(Finding(
                tool="zap", rule_id=f"zap-{a.get('pluginid') or '?'}",
                message=f"{nome}: su {quanti} {'indirizzo' if quanti == 1 else 'indirizzi'} di {indirizzo} "
                        f"(es. {esempio})" + (f". Rimedio: {rimedio}" if rimedio else ""),
                severity=_RISCHIO.get(str(a.get("riskcode")), Severity.INFO), category=Category.SECURITY,
                cwe=[f"CWE-{cwe}"] if cwe.isdigit() and int(cwe) > 0 else [],
                confidence=_FIDUCIA.get(str(a.get("confidence")))))
    return out


def zap(indirizzo: str, minuti: int = 1, runner=None) -> tuple[ToolRun, list[Finding]]:
    """La scansione passiva di ZAP sull'indirizzo dato dalla persona."""
    from tcv.tools.trivy import docker_assente

    indirizzo = controlla_indirizzo(indirizzo)
    if not 1 <= minuti <= 60:
        raise ErroreDinamica("minuti: da 1 a 60")
    motivo = docker_assente("la scansione di ZAP")
    if motivo:
        raise ErroreDinamica(motivo + f" (ZAP gira nell'immagine ufficiale {IMMAGINE_ZAP})")
    docker = which("docker") or "docker"
    inizio = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="tcv-zap-") as tmp:
        cartella = Path(tmp)
        if not _windows():
            cartella.chmod(0o777)  # nel container ZAP scrive come utente "zap"
        res = (runner or run)(comando_zap(docker, indirizzo, cartella, minuti), timeout=minuti * 60 + 900)
        report = cartella / "zap.json"
        if res.timed_out:
            raise ErroreDinamica("ZAP non ha finito in tempo")
        # 0 nessun avviso, 1 FAIL, 2 WARN; 3 = ZAP non e' riuscito (indirizzo irraggiungibile, immagine...)
        if res.returncode not in (0, 1, 2) or not report.is_file():
            raise ErroreDinamica(f"ZAP non e' riuscito (codice {res.returncode}): "
                                 f"{first_line(res.stderr) or first_line(res.stdout) or 'nessun report'}")
        findings = parse_zap(report.read_text(encoding="utf-8", errors="replace"), indirizzo)
    return ToolRun("zap", ToolState.OK, f"ZAP baseline (passiva) su {indirizzo}", findings,
                   time.monotonic() - inizio, IMMAGINE_ZAP), findings


# ------------------------------------------------------------ atheris (fuzz)
_BERSAGLIO = re.compile(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*:[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*")
_ECCEZIONE = re.compile(r"[A-Za-z_][\w.]*")

PROVA = r'''"""Banco di prova di THE CODE VERIFIER per atheris (scritto in una cartella provvisoria)."""
import builtins, importlib, os, sys
import atheris

MODULO, FUNZIONE = os.environ["TCV_FUZZ_BERSAGLIO"].split(":")
TESTO = os.environ.get("TCV_FUZZ_INGRESSO", "testo") == "testo"
with atheris.instrument_imports():
    modulo = importlib.import_module(MODULO)
funzione = modulo
for pezzo in FUNZIONE.split("."):
    funzione = getattr(funzione, pezzo)


def _eccezione(nome):
    if "." not in nome:
        return getattr(builtins, nome)
    mod, _, cls = nome.rpartition(".")
    return getattr(importlib.import_module(mod), cls)


ATTESE = tuple(_eccezione(n) for n in os.environ.get("TCV_FUZZ_ATTESE", "ValueError").split(",") if n)


def prova(dati):
    if TESTO:
        dati = atheris.FuzzedDataProvider(dati).ConsumeUnicodeNoSurrogates(len(dati))
    try:
        funzione(dati)
    except ATTESE:
        pass


atheris.Setup(sys.argv, prova)
atheris.Fuzz()
'''


def controlla_fuzz(bersaglio: str, secondi: int, ingresso: str, attese: list[str]) -> None:
    if not _BERSAGLIO.fullmatch(bersaglio or ""):
        raise ErroreDinamica(f"funzione non valida {bersaglio!r}: serve modulo:funzione, es. mioprogetto.lettore:leggi")
    if not 1 <= secondi <= SECONDI_MAX:
        raise ErroreDinamica(f"secondi: da 1 a {SECONDI_MAX}")
    if ingresso not in ("testo", "bytes"):
        raise ErroreDinamica("ingresso: testo o bytes")
    for n in attese:
        if not _ECCEZIONE.fullmatch(n):
            raise ErroreDinamica(f"eccezione attesa non valida {n!r}")


def comando_fuzz(python: str, prova: Path, cartella: Path, secondi: int) -> list[str]:
    return [python, str(prova), f"-max_total_time={secondi}", f"-artifact_prefix={cartella}{os.sep}",
            "-timeout=10", "-rss_limit_mb=2048"]


def parse_fuzz(uscita: str, root: Path, bersaglio: str) -> tuple[list[Finding], str]:
    """Le righe di atheris/libFuzzer: eccezione non attesa, tempo scaduto, memoria finita. Restituisce i
    risultati e il nome del file con il caso che li riproduce (vuoto se non c'e')."""
    caso = re.search(r"Test unit written to (\S+)", uscita)
    nome_caso = Path(caso.group(1)).name if caso else ""
    dove = f" Il caso che lo riproduce e' in tcv-report/fuzz/{nome_caso}." if nome_caso else ""
    funzione = bersaglio.split(":", 1)[1]
    if "Uncaught Python exception" in uscita:
        dopo = uscita.split("Uncaught Python exception", 1)[1].splitlines()[1:]
        eccezione = next((r.strip() for r in dopo if r.strip()), "eccezione")
        frame = re.findall(r'File "([^"]+)", line (\d+)', "\n".join(dopo[:200]))
        percorso = riga = None
        for file, n in reversed(frame):
            p = Path(file)
            try:
                rel = p.resolve().relative_to(root.resolve()).as_posix()
            except (ValueError, OSError):
                continue
            if "site-packages" not in rel and not rel.startswith((".venv/", "venv/")):
                percorso, riga = rel, int(n)
                break
        return [Finding(tool="fuzz", rule_id="fuzz-eccezione", severity=Severity.MEDIUM, category=Category.BUG,
                        path=percorso, line=riga, cwe=["CWE-248"],
                        message=f"con un dato costruito dal fuzzing {funzione} si ferma con {eccezione[:200]}: un "
                                "ingresso malformato fa cadere il programma invece di essere rifiutato con un errore "
                                f"previsto.{dove}")], nome_caso
    if re.search(r"libFuzzer: timeout", uscita):
        return [Finding(tool="fuzz", rule_id="fuzz-tempo", severity=Severity.MEDIUM, category=Category.BUG,
                        cwe=["CWE-400"],
                        message=f"con un dato costruito dal fuzzing {funzione} non finisce entro 10 secondi: un "
                                f"ingresso fatto apposta puo' bloccare il programma.{dove}")], nome_caso
    if re.search(r"libFuzzer: out-of-memory", uscita):
        return [Finding(tool="fuzz", rule_id="fuzz-memoria", severity=Severity.MEDIUM, category=Category.BUG,
                        cwe=["CWE-400"],
                        message=f"con un dato costruito dal fuzzing {funzione} usa piu' di 2 GB di memoria: un "
                                f"ingresso fatto apposta puo' esaurire la memoria.{dove}")], nome_caso
    return [], nome_caso


def fuzz(root: Path, bersaglio: str, secondi: int = 60, ingresso: str = "testo", attese: list[str] | None = None,
         untrusted: bool = False, runner=None) -> tuple[ToolRun, list[Finding], tuple[str, bytes] | None]:
    """Prova la funzione per `secondi` in un processo separato. Restituisce anche il caso che la fa cadere
    (nome del file, primi byte) da salvare nel report."""
    from tcv.config import load_config
    from tcv.tools.tests_runner import project_python

    attese = attese or ["ValueError"]
    controlla_fuzz(bersaglio, secondi, ingresso, attese)
    if untrusted or load_config(root).untrusted:
        raise ErroreDinamica("progetto non fidato: il fuzzing esegue il codice del progetto e non si fa")
    if _windows():
        raise ErroreDinamica("atheris non gira su Windows: lanciare il fuzzing da WSL, Linux o macOS "
                             "(pip install atheris nell'ambiente del progetto)")
    python = project_python(root)
    esegui = runner or run
    if esegui([python, "-c", "import atheris"], cwd=root, timeout=120).returncode != 0:
        raise ErroreDinamica(f"atheris non e' installato nell'ambiente del progetto ({python}): pip install atheris")
    inizio = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="tcv-fuzz-") as tmp:
        cartella = Path(tmp)
        prova = cartella / "tcv_prova_fuzz.py"
        prova.write_text(PROVA, encoding="utf-8")
        percorsi = [str(root)] + ([str(root / "src")] if (root / "src").is_dir() else [])
        env = {"TCV_FUZZ_BERSAGLIO": bersaglio, "TCV_FUZZ_INGRESSO": ingresso, "TCV_FUZZ_ATTESE": ",".join(attese),
               "PYTHONPATH": os.pathsep.join(percorsi + [os.environ.get("PYTHONPATH", "")]).rstrip(os.pathsep)}
        res = esegui(comando_fuzz(python, prova, cartella, secondi), cwd=root, timeout=secondi + 300, env=env)
        uscita = (res.stdout or "") + "\n" + (res.stderr or "")
        if "No module named" in uscita and "Uncaught Python exception" not in uscita:
            raise ErroreDinamica(f"la funzione non si importa: {_riga(uscita, 'No module named')}")
        if re.search(r"AttributeError: module .* has no attribute", uscita) and "INITED" not in uscita:
            raise ErroreDinamica(f"la funzione non c'e': {_riga(uscita, 'has no attribute')}")
        findings, nome_caso = parse_fuzz(uscita, root, bersaglio)
        caso = None
        if nome_caso and (cartella / nome_caso).is_file():
            caso = (nome_caso, (cartella / nome_caso).read_bytes()[:MAX_CASO])
        if not findings and res.returncode != 0 and not res.timed_out:
            raise ErroreDinamica(f"atheris non e' riuscito (codice {res.returncode}): {first_line(res.stderr)}")
    prove = re.findall(r"#(\d+)\s+(?:DONE|pulse|NEW|REDUCE|INITED)", uscita)
    quante = f", {prove[-1]} prove" if prove else ""
    return ToolRun("fuzz", ToolState.OK, f"atheris su {bersaglio} per {secondi} s{quante}", findings,
                   time.monotonic() - inizio, "atheris"), findings, caso


def _riga(testo: str, pezzo: str) -> str:
    return next((r.strip() for r in testo.splitlines() if pezzo in r), pezzo)[:200]


# ------------------------------------------------- nel report gia' scritto
def unisci(root: Path, report: dict | None, run_: ToolRun, findings: list[Finding]) -> dict:
    """Il report con i risultati nuovi di uno strumento al posto di quelli della volta prima. Senza un report
    se ne crea uno con solo questi."""
    from tcv.config import load_config
    from tcv.context import build_context
    from tcv.engine import ScanResult
    from tcv.enrich import SourceCache, assign_fingerprints, attach_snippets
    from tcv.review import apply_reviews, load_reviews
    from tcv.scoring import by_priority, compute

    ctx = build_context(root)
    src = SourceCache(ctx)
    attach_snippets(findings, src)
    assign_fingerprints(findings, src)
    apply_reviews(findings, load_reviews(root))
    if report is None:
        from datetime import datetime, timezone
        nuovo = ScanResult(root, datetime.now(timezone.utc).isoformat(timespec="seconds"), ctx, load_config(root),
                           [run_], by_priority(findings), compute(findings))
        return nuovo.to_dict()
    altri = [Finding.from_dict(f) for f in report.get("findings", []) if f.get("tool") != run_.name]
    tutti = by_priority(altri + findings)
    scores = compute(tutti)
    tools = [t for t in report.get("tools", []) if t.get("name") != run_.name] + [run_.to_dict()]
    attivi = [f for f in tutti if f.status.value == "active"]
    summary = {**(report.get("summary") or {}), "active": len(attivi),
               "suppressed": len(tutti) - len(attivi), "pending_review": sum(1 for f in attivi if not f.review)}
    return {**report, "scores": scores.to_dict(), "tools": tools, "summary": summary,
            "findings": [f.to_dict() for f in tutti]}
