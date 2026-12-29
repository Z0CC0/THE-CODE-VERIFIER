"""Prove sul programma in funzione, solo su richiesta: DAST con ZAP baseline, fuzzing leggero con atheris e
prova delle API dallo schema OpenAPI con Schemathesis.

Non fanno parte di una scansione normale: si lanciano con un comando apposta (`tcv dast`, `tcv fuzz`, `tcv api`,
`scans.dast`, `scans.fuzz`, `scans.api`) e i loro risultati entrano nel report gia' scritto, al posto
di quelli della volta prima dello stesso tipo (gli altri restano).

- ZAP baseline (passiva): l'immagine Docker ufficiale di ZAP visita l'indirizzo dato dalla persona e guarda le
  risposte (intestazioni di sicurezza, cookie, errori che rivelano troppo...) senza attaccare. Serve Docker.
- atheris: prova una funzione Python di lettura dati (un parser) con ingressi costruiti apposta per N secondi,
  in un processo separato. ESEGUE il codice del progetto: mai per un progetto non fidato. atheris non gira su
  Windows.
- Schemathesis: legge lo schema OpenAPI di un'API gia' avviata dalla persona e le manda richieste costruite dallo
  schema (anche sbagliate apposta), poi guarda le risposte: errori 500, risposte fuori schema, stati non
  documentati, autenticazione ignorata. Le richieste possono scrivere dati (POST, PUT, DELETE): solo su un'app
  propria in prova. TCV non avvia l'app; un indirizzo che non e' di questo computer va chiesto con `remoto`. Mai
  per un progetto non fidato. Programma esterno: `pip install schemathesis` in un ambiente a parte (TCV lo cerca
  anche in <cartella degli strumenti>/schemathesis/venv).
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

from tcv.letture import cifre
from tcv.lingua import M_, tr
from tcv.models import Category, Finding, Severity, ToolRun, ToolState
from tcv.runner import first_line, run, which

IMMAGINE_ZAP = "ghcr.io/zaproxy/zaproxy:stable"
MAX_CASO = 64 * 1024          # byte del caso che fa cadere la funzione copiati nel report
SECONDI_MAX = 3600


class ErroreDinamica(Exception):
    """La prova non si puo' fare (Docker o atheris mancanti, Windows, progetto non fidato, valore sbagliato).
    `parametro` e' il parametro del comando da cambiare, quando non e' quello principale (il testo e' tradotto: chi
    chiama non lo deve cercare li')."""

    def __init__(self, messaggio: str, parametro: str | None = None):
        super().__init__(messaggio)
        self.parametro = parametro


def _windows() -> bool:
    return sys.platform.startswith("win")


# ---------------------------------------------------------------- ZAP (DAST)
def controlla_indirizzo(indirizzo: str) -> str:
    """Solo http/https con un nome di host, niente spazi ne' '-' iniziale (diventa un argomento di ZAP)."""
    parti = urlsplit(indirizzo.strip())
    if parti.scheme not in ("http", "https") or not parti.hostname or re.search(r"\s", indirizzo) \
            or indirizzo.startswith("-"):
        raise ErroreDinamica(tr("indirizzo non valido {indirizzo!r}: serve un indirizzo http:// o https:// completo",
                                  indirizzo=indirizzo))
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
        raise ErroreDinamica(tr("il report di ZAP non e' JSON: {exc}", exc=exc)) from None
    out = []
    for sito in dati.get("site") or []:
        for a in sito.get("alerts") or []:
            if str(a.get("confidence")) == "0":  # ZAP stesso lo ritiene un falso positivo
                continue
            istanze = a.get("instances") or []
            esempio = next((str(i.get("uri")) for i in istanze if i.get("uri")), indirizzo)
            grezzo = a.get("alert") or a.get("name")
            nome = _pulito(str(grezzo), 120) if grezzo else M_("avviso di ZAP")
            quanti = int(a.get("count") or len(istanze) or 1)
            rimedio = _pulito(str(a.get("solution") or ""))
            cwe = str(a.get("cweid") or "")
            out.append(Finding(
                tool="zap", rule_id=f"zap-{a.get('pluginid') or '?'}",
                message=(M_("{nome}: su 1 indirizzo di {indirizzo} (es. {esempio})", nome=nome, indirizzo=indirizzo,
                            esempio=esempio) if quanti == 1
                         else M_("{nome}: su {n} indirizzi di {indirizzo} (es. {esempio})", nome=nome, n=quanti,
                                 indirizzo=indirizzo, esempio=esempio))
                        + (M_(". Rimedio: {rimedio}", rimedio=rimedio) if rimedio else ""),
                severity=_RISCHIO.get(str(a.get("riskcode")), Severity.INFO), category=Category.SECURITY,
                cwe=[f"CWE-{cwe}"] if cifre(cwe) and int(cwe) > 0 else [],
                confidence=_FIDUCIA.get(str(a.get("confidence")))))
    return out


def zap(indirizzo: str, minuti: int = 1, runner=None) -> tuple[ToolRun, list[Finding]]:
    """La scansione passiva di ZAP sull'indirizzo dato dalla persona."""
    from tcv.tools.trivy import docker_assente

    indirizzo = controlla_indirizzo(indirizzo)
    if not 1 <= minuti <= 60:
        raise ErroreDinamica(tr("minuti: da 1 a 60"))
    motivo = docker_assente(tr("la scansione di ZAP"))
    if motivo:
        raise ErroreDinamica(motivo + tr(" (ZAP gira nell'immagine ufficiale {immagine})", immagine=IMMAGINE_ZAP))
    docker = which("docker") or "docker"
    inizio = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="tcv-zap-") as tmp:
        cartella = Path(tmp)
        if not _windows():
            cartella.chmod(0o777)  # nel container ZAP scrive come utente "zap"
        res = (runner or run)(comando_zap(docker, indirizzo, cartella, minuti), timeout=minuti * 60 + 900)
        report = cartella / "zap.json"
        if res.timed_out:
            raise ErroreDinamica(tr("ZAP non ha finito in tempo"))
        # 0 nessun avviso, 1 FAIL, 2 WARN; 3 = ZAP non e' riuscito (indirizzo irraggiungibile, immagine...)
        if res.returncode not in (0, 1, 2) or not report.is_file():
            raise ErroreDinamica(tr("ZAP non e' riuscito (codice {codice}): {errore}", codice=res.returncode,
                                    errore=first_line(res.stderr) or first_line(res.stdout) or tr("nessun report")))
        findings = parse_zap(report.read_text(encoding="utf-8", errors="replace"), indirizzo)
    return ToolRun("zap", ToolState.OK, tr("ZAP baseline (passiva) su {indirizzo}", indirizzo=indirizzo), findings,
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
        raise ErroreDinamica(tr("funzione non valida {bersaglio!r}: serve modulo:funzione, es. mioprogetto.lettore:leggi",
                                bersaglio=bersaglio))
    if not 1 <= secondi <= SECONDI_MAX:
        raise ErroreDinamica(tr("secondi: da 1 a {massimo}", massimo=SECONDI_MAX))
    if ingresso not in ("testo", "bytes"):
        raise ErroreDinamica(tr("ingresso: testo o bytes"))
    for n in attese:
        if not _ECCEZIONE.fullmatch(n):
            raise ErroreDinamica(tr("eccezione attesa non valida {n!r}", n=n))


def comando_fuzz(python: str, prova: Path, cartella: Path, secondi: int) -> list[str]:
    return [python, str(prova), f"-max_total_time={secondi}", f"-artifact_prefix={cartella}{os.sep}",
            "-timeout=10", "-rss_limit_mb=2048"]


def parse_fuzz(uscita: str, root: Path, bersaglio: str) -> tuple[list[Finding], str]:
    """Le righe di atheris/libFuzzer: eccezione non attesa, tempo scaduto, memoria finita. Restituisce i
    risultati e il nome del file con il caso che li riproduce (vuoto se non c'e')."""
    caso = re.search(r"Test unit written to (\S+)", uscita)
    nome_caso = Path(caso.group(1)).name if caso else ""
    dove = M_(" Il caso che lo riproduce e' in tcv-report/fuzz/{nome}.", nome=nome_caso) if nome_caso else ""
    funzione = bersaglio.split(":", 1)[1]
    if "Uncaught Python exception" in uscita:
        dopo = uscita.split("Uncaught Python exception", 1)[1].splitlines()[1:]
        eccezione = next((r.strip()[:200] for r in dopo if r.strip()), None) or M_("eccezione")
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
                        message=M_("con un dato costruito dal fuzzing {funzione} si ferma con {eccezione}: un "
                                   "ingresso malformato fa cadere il programma invece di essere rifiutato con un "
                                   "errore previsto.{dove}", funzione=funzione, eccezione=eccezione,
                                   dove=dove))], nome_caso
    if re.search(r"libFuzzer: timeout", uscita):
        return [Finding(tool="fuzz", rule_id="fuzz-tempo", severity=Severity.MEDIUM, category=Category.BUG,
                        cwe=["CWE-400"],
                        message=M_("con un dato costruito dal fuzzing {funzione} non finisce entro 10 secondi: un "
                                   "ingresso fatto apposta puo' bloccare il programma.{dove}", funzione=funzione,
                                   dove=dove))], nome_caso
    if re.search(r"libFuzzer: out-of-memory", uscita):
        return [Finding(tool="fuzz", rule_id="fuzz-memoria", severity=Severity.MEDIUM, category=Category.BUG,
                        cwe=["CWE-400"],
                        message=M_("con un dato costruito dal fuzzing {funzione} usa piu' di 2 GB di memoria: un "
                                   "ingresso fatto apposta puo' esaurire la memoria.{dove}", funzione=funzione,
                                   dove=dove))], nome_caso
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
        raise ErroreDinamica(tr("progetto non fidato: il fuzzing esegue il codice del progetto e non si fa"))
    if _windows():
        raise ErroreDinamica(tr("atheris non gira su Windows: lanciare il fuzzing da WSL, Linux o macOS "
                                "(pip install atheris nell'ambiente del progetto)"))
    python = project_python(root)
    esegui = runner or run
    if esegui([python, "-c", "import atheris"], cwd=root, timeout=120).returncode != 0:
        raise ErroreDinamica(tr("atheris non e' installato nell'ambiente del progetto ({python}): pip install atheris",
                                python=python))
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
            raise ErroreDinamica(tr("la funzione non si importa: {riga}", riga=_riga(uscita, 'No module named')))
        if re.search(r"AttributeError: module .* has no attribute", uscita) and "INITED" not in uscita:
            raise ErroreDinamica(tr("la funzione non c'e': {riga}", riga=_riga(uscita, 'has no attribute')))
        findings, nome_caso = parse_fuzz(uscita, root, bersaglio)
        caso = None
        if nome_caso and (cartella / nome_caso).is_file():
            caso = (nome_caso, (cartella / nome_caso).read_bytes()[:MAX_CASO])
        if not findings and res.returncode != 0 and not res.timed_out:
            raise ErroreDinamica(tr("atheris non e' riuscito (codice {codice}): {errore}", codice=res.returncode,
                                    errore=first_line(res.stderr)))
    prove = re.findall(r"#(\d+)\s+(?:DONE|pulse|NEW|REDUCE|INITED)", uscita)
    quante = tr(", {n} prove", n=prove[-1]) if prove else ""
    return ToolRun("fuzz", ToolState.OK, tr("atheris su {bersaglio} per {secondi} s{quante}", bersaglio=bersaglio,
                                            secondi=secondi, quante=quante), findings,
                   time.monotonic() - inizio, "atheris"), findings, caso


def _riga(testo: str, pezzo: str) -> str:
    return next((r.strip() for r in testo.splitlines() if pezzo in r), pezzo)[:200]


# ------------------------------------------------------- Schemathesis (API)
ESEMPI_MAX = 1000
_LOCALI = ("localhost", "127.0.0.1", "::1")
# (id della regola, gravita', categoria) per famiglia di controlli di Schemathesis
REGOLE_API = {
    "api-errore-server": (Severity.HIGH, Category.BUG),
    "api-autenticazione-ignorata": (Severity.HIGH, Category.SECURITY),
    "api-risorsa-cancellata": (Severity.MEDIUM, Category.SECURITY),
    "api-risposta-fuori-schema": (Severity.MEDIUM, Category.BUG),
    "api-dati-non-validi-accettati": (Severity.LOW, Category.BUG),
    "api-difforme-dallo-schema": (Severity.LOW, Category.QUALITY),
}
_SERVER = {"ST101", "ST102", "ST113", "ST119", "ST121"}


def classifica_api(codice: str, titolo: str) -> str:
    """La regola di TCV per un fallimento di Schemathesis (codice STnnn e titolo, es. «ST101 Server error»)."""
    t = titolo.lower()
    if codice in _SERVER or "server error" in t:
        return "api-errore-server"
    if "auth" in t:
        return "api-autenticazione-ignorata"
    if "deleted" in t or codice == "ST301":
        return "api-risorsa-cancellata"
    if "violates schema" in t or "schema violation" in t or "response" in t and "schema" in t:
        return "api-risposta-fuori-schema"
    if "accepted" in t or "invalid" in t:
        return "api-dati-non-validi-accettati"
    return "api-difforme-dallo-schema"


def controlla_api(schema: str, indirizzo: str | None, esempi: int, minuti: int, remoto: bool, root: Path) -> str:
    """Restituisce lo schema da dare a Schemathesis (indirizzo, o file dentro il progetto)."""
    if not 1 <= esempi <= ESEMPI_MAX:
        raise ErroreDinamica(tr("esempi: da 1 a {massimo}", massimo=ESEMPI_MAX))
    if not 1 <= minuti <= 60:
        raise ErroreDinamica(tr("minuti: da 1 a 60"))
    schema = (schema or "").strip()
    if schema.startswith(("http://", "https://")):
        controlla_indirizzo(schema)
    else:
        if schema.startswith("-") or not schema:
            raise ErroreDinamica(tr("schema non valido {schema!r}: un indirizzo http(s) o un file dello schema",
                                    schema=schema))
        path = (root / schema).resolve()
        if not path.is_file() or not path.is_relative_to(root.resolve()):
            raise ErroreDinamica(tr("schema {schema!r}: file non trovato nel progetto", schema=schema))
        if not indirizzo:
            raise ErroreDinamica(tr("con uno schema da file serve l'indirizzo dell'API (es. http://127.0.0.1:8000)"),
                                 "indirizzo")
        schema = str(path)
    for u in (schema, indirizzo):
        if u and u.startswith(("http://", "https://")):
            host = urlsplit(controlla_indirizzo(u)).hostname
            if host not in _LOCALI and not remoto:
                raise ErroreDinamica(tr("{host} non e' questo computer: le richieste di prova possono scrivere o "
                                        "cancellare dati; per un'API in prova altrove serve remote=true", host=host),
                                     "remoto")
    return schema


def comando_api(exe: str, schema: str, indirizzo: str | None, esempi: int, cartella: Path,
                solo_lettura: bool = False) -> list[str]:
    cmd = [exe, "run", schema, "--checks", "all", "--max-examples", str(esempi),
           "--phases", "examples,coverage,fuzzing,stateful", "--report", "junit", "--report-dir", str(cartella),
           "--no-color"]
    if indirizzo:
        cmd += ["--url", indirizzo]
    if solo_lettura:  # solo GET: nessuna richiesta di prova puo' creare, cambiare o cancellare dati
        cmd += ["--include-method", "GET"]
    return cmd


_PUNTO_ST = re.compile(r"^- (ST\d{3}) (.+)$", re.M)


def _risultati_api(errore, operazione: str, dove: str, visti: dict[tuple[str, str], Finding]) -> None:
    """I risultati di un fallimento di Schemathesis su un'operazione, uno per regola nuova, messi in `visti`."""
    testo = errore.text or ""
    stato = re.search(r"Received: (\d{3})", testo) or re.search(r"^\[(\d{3})\]", testo, re.M)
    riproduci = re.search(r"^\s*(curl .+)$", testo, re.M)
    messaggio = errore.get("message")
    # il titolo senza spazi ai lati (come lo scriveva il messaggio); senza punti STnnn, quello del rapporto
    punti = ([(c, t.strip()) for c, t in _PUNTO_ST.findall(testo)]
             or [("", _pulito(messaggio, 80) if messaggio else M_("fallimento"))])
    regole = [classifica_api(c, t) for c, t in punti]
    for (codice, titolo), regola in zip(punti, regole, strict=True):
        if (operazione, regola) in visti:
            continue
        if regola == "api-difforme-dallo-schema" and "api-errore-server" in regole:
            continue  # lo stato 500 non documentato e' lo stesso errore del server: uno basta
        sev, cat = REGOLE_API[regola]
        msg = (M_("{titolo} ({codice}) su {operazione} di {dove}", titolo=titolo, codice=codice, operazione=operazione,
                  dove=dove) if codice
               else M_("{titolo} su {operazione} di {dove}", titolo=titolo, operazione=operazione, dove=dove))
        if stato:
            msg += M_(": risposta {stato}", stato=stato.group(1))
        f = Finding(tool="api", rule_id=regola, message=msg, severity=sev, category=cat)
        if riproduci:
            f.nota(M_("Per riprodurlo: {comando}", comando=_pulito(riproduci.group(1), 400)))
        visti[(operazione, regola)] = f


def parse_api(xml_testo: str, dove: str) -> list[Finding]:
    """Il rapporto JUnit di Schemathesis: un risultato per operazione e regola, con come riprodurlo."""
    import xml.etree.ElementTree as ET  # tcv: ignore[B405] rapporto scritto da Schemathesis nella cartella provvisoria

    try:
        radice = ET.fromstring(xml_testo)  # tcv: ignore[B314] idem
    except ET.ParseError as exc:
        raise ErroreDinamica(tr("il rapporto di Schemathesis non si legge: {exc}", exc=exc)) from None
    visti: dict[tuple[str, str], Finding] = {}
    for caso in radice.iter("testcase"):
        operazione = caso.get("name") or "?"
        for errore in [*caso.iter("failure"), *caso.iter("error")]:
            _risultati_api(errore, operazione, dove, visti)
    return list(visti.values())


def schemathesis() -> str | None:
    return which("schemathesis", "st")


def api(root: Path, schema: str, indirizzo: str | None = None, esempi: int = 50, minuti: int = 5,
        remoto: bool = False, untrusted: bool = False, runner=None,
        solo_lettura: bool = False) -> tuple[ToolRun, list[Finding]]:
    """Schemathesis sullo schema OpenAPI di un'API gia' in funzione."""
    from tcv.config import load_config

    if untrusted or load_config(root).untrusted:
        raise ErroreDinamica(tr("progetto non fidato: la prova delle API non si fa (lo schema e le richieste "
                                "vengono dal progetto)"))
    schema_da_usare = controlla_api(schema, indirizzo, esempi, minuti, remoto, root)
    if indirizzo:
        controlla_indirizzo(indirizzo)
    exe = schemathesis()
    if not exe:
        raise ErroreDinamica(tr("Schemathesis non c'e': installarlo in un ambiente a parte, es. python -m venv "
                                "<cartella degli strumenti di TCV>/schemathesis/venv e poi pip install schemathesis "
                                "in quell'ambiente (o pipx install schemathesis)"))
    inizio = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="tcv-api-") as tmp:
        cartella = Path(tmp)
        res = (runner or run)(comando_api(exe, schema_da_usare, indirizzo, esempi, cartella, solo_lettura),
                              cwd=root,
                              timeout=minuti * 60)
        rapporti = sorted(cartella.glob("junit*.xml"))
        if res.timed_out and not rapporti:
            raise ErroreDinamica(tr("Schemathesis non ha finito in {minuti} minuti: meno esempi o piu' minuti",
                                    minuti=minuti))
        # 0 tutto bene, 1 qualche controllo fallito; 2 non ha potuto lavorare (schema, indirizzo, opzioni)
        if res.returncode not in (0, 1) or not rapporti:
            raise ErroreDinamica(tr("Schemathesis non e' riuscito (codice {codice}): {errore}", codice=res.returncode,
                                    errore=_riga_utile(res.stdout + chr(10) + res.stderr)))
        dove = indirizzo or _base(schema)
        findings = parse_api(rapporti[-1].read_text(encoding="utf-8", errors="replace"), dove)
    operazioni = re.search(r"Tested: (\d+)", res.stdout or "")
    quante = tr(", {n} operazioni", n=operazioni.group(1)) if operazioni else ""
    sola = tr(", solo richieste GET") if solo_lettura else ""
    return ToolRun("api", ToolState.OK, tr("Schemathesis su {dove}{quante}, {esempi} esempi per operazione{sola}",
                                           dove=dove, quante=quante, esempi=esempi, sola=sola),
                   findings, time.monotonic() - inizio, first_line(run([exe, "--version"], timeout=30).stdout)
                   if runner is None else "schemathesis"), findings


def _base(indirizzo: str) -> str:
    """http://host:porta di un indirizzo (quello dello schema, se l'API non e' data a parte)."""
    parti = urlsplit(indirizzo)
    return urlunsplit((parti.scheme, parti.netloc, "", "", "")) if parti.scheme in ("http", "https") else indirizzo


def _riga_utile(testo: str) -> str:
    righe = [r.strip() for r in testo.splitlines() if r.strip() and not set(r.strip()) <= set("=-_ ")]
    errore = next((r for r in righe if "error" in r.lower() or "errore" in r.lower()), righe[0] if righe else "")
    return errore[:200] or "nessun messaggio"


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
    from tcv.voto import Copertura, campi, valuta

    ctx = build_context(root)
    src = SourceCache(ctx)
    attach_snippets(findings, src)
    assign_fingerprints(findings, src)
    apply_reviews(findings, load_reviews(root))
    if report is None:
        from datetime import datetime, timezone
        cfg = load_config(root)
        nuovo = ScanResult(root, datetime.now(timezone.utc).isoformat(timespec="seconds"), ctx, cfg, [run_],
                           by_priority(findings), compute(findings, valuta(ctx, ctx, cfg, [run_])))
        return nuovo.to_dict()
    altri = [Finding.from_dict(f) for f in report.get("findings", []) if f.get("tool") != run_.name]
    tutti = by_priority(altri + findings)
    scores = compute(tutti, Copertura(*campi(report.get("scores") or {})[1:]))
    tools = [t for t in report.get("tools", []) if t.get("name") != run_.name] + [run_.to_dict()]
    attivi = [f for f in tutti if f.status.value == "active" and not f.da_semplificare]
    summary = {**(report.get("summary") or {}), "active": len(attivi),
               "suppressed": sum(1 for f in tutti if f.status.value != "active"), "pending_review": sum(1 for f in attivi if not f.review)}
    return {**report, "scores": scores.to_dict(), "tools": tools, "summary": summary,
            "findings": [f.to_dict() for f in tutti]}
