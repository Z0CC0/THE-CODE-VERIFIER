"""`tcv setup`: install missing scanners.

Tools published as executables on GitHub are downloaded by THE CODE VERIFIER
itself (tcv.download: official repository, SHA-256 checked, no administrator
rights); the others come from pip, winget or brew. Python tools with many pinned
dependencies (checkov, pyre-check) get a virtual environment of their own in the
tools folder ("pip a parte"), so they never change the environment TCV runs in. Package ids come from the
package managers' public catalogues. Nothing is installed without an explicit
confirmation (interactive prompt or --yes).
"""

from __future__ import annotations

import subprocess  # tcv: ignore[B404] avvia i gestori di pacchetti; mai con shell=True
import sys
from dataclasses import dataclass

from tcv import download
from tcv.lingua import inglese, tr
from tcv.runner import which
from tcv.tools import all_tools
from tcv.tools.base import current_os
from tcv.models import ToolState

PIP = "pip"
PIP_APARTE = "pip a parte"  # in un ambiente virtuale solo suo, nella cartella degli strumenti
WINGET = "winget"
BREW = "brew"
DOWNLOAD = "scarica"
NPM = "npm"  # npm install --global, senza eseguire gli script dei pacchetti
NPM_APARTE = "npm a parte"  # in una cartella solo sua, nella cartella degli strumenti, senza script

# tool name -> {manager: package id}
PACKAGES: dict[str, dict[str, str]] = {
    "bandit": {PIP: "bandit"},
    "ruff": {PIP: "ruff"},
    "pip-audit": {PIP: "pip-audit"},
    "checkov": {PIP_APARTE: "checkov"},
    "mypy": {PIP: "mypy"},
    "vulture": {PIP: "vulture"},
    "pysa": {PIP_APARTE: "pyre-check"},
    "gitleaks": {WINGET: "Gitleaks.Gitleaks", BREW: "gitleaks"},
    "trivy": {WINGET: "AquaSecurity.Trivy", BREW: "trivy"},
    "osv-scanner": {WINGET: "Google.OSVScanner", BREW: "osv-scanner"},
    "shellcheck": {WINGET: "koalaman.shellcheck", BREW: "shellcheck"},
    "cppcheck": {WINGET: "Cppcheck.Cppcheck", BREW: "cppcheck"},
    "golangci-lint": {WINGET: "GolangCI.golangci-lint", BREW: "golangci-lint"},
    "hadolint": {WINGET: "hadolint.hadolint", BREW: "hadolint"},
    "flawfinder": {PIP: "flawfinder"},
    "pmd": {BREW: "pmd"},
    "spotbugs": {BREW: "spotbugs"},
    "phpstan": {BREW: "phpstan"},
    "brakeman": {BREW: "brakeman"},
    # niente < nelle versioni: npm.cmd passa da cmd.exe
    "eslint": {NPM_APARTE: "eslint typescript-eslint typescript@~6.0.0 eslint-plugin-no-unsanitized@4", NPM: "eslint"},
    "tsc": {NPM_APARTE: "typescript@6"},
    "jscpd": {NPM_APARTE: "jscpd"},
    "pyright": {NPM_APARTE: "pyright"},
    "flow-js": {NPM_APARTE: "@babel/parser@7.29.21"},  # 7.x: funziona anche con Node vecchi (la 8 vuole Node 22)
}

# Preferred manager order per platform.
MANAGERS = {"windows": (PIP, PIP_APARTE, DOWNLOAD, WINGET, NPM_APARTE, NPM),
            "macos": (PIP, PIP_APARTE, DOWNLOAD, BREW, NPM_APARTE, NPM),
            "linux": (PIP, PIP_APARTE, DOWNLOAD, BREW, NPM_APARTE, NPM)}


def _cartella_aparte(tool: str, tipo: str, scrivi: bool):
    """La cartella dove `tcv setup` ha installato a parte lo strumento (tipo "venv" o "node"). Per leggere (versione,
    pacchetti, parser): quella di lavoro se c'e', altrimenti quella solo da leggere (TCV_TOOLS_READONLY_DIR) se ce l'ha.
    Per scrivere (`scrivi=True`, le installazioni): sempre e solo quella di lavoro."""
    from tcv import luoghi
    cartella = download.tools_dir() / tool / tipo
    altra = None if scrivi or cartella.exists() else luoghi.strumenti_in_lettura()
    if altra is not None and (altra / tool / tipo).is_dir():
        return altra / tool / tipo
    return cartella


def venv_dir(tool: str, scrivi: bool = False):
    return _cartella_aparte(tool, "venv", scrivi)


def node_dir(tool: str, scrivi: bool = False):
    return _cartella_aparte(tool, "node", scrivi)


def _venv_python(venv) -> str:
    return str(venv / ("Scripts/python.exe" if sys.platform.startswith("win") else "bin/python"))


@dataclass
class Step:
    tool: str
    manager: str | None
    package: str | None
    command: list[str] | None
    manual_hint: str = ""

    @property
    def automatic(self) -> bool:
        return self.command is not None


def _command(manager: str, package: str) -> list[str] | None:
    if manager == DOWNLOAD:
        return ["scarica", package]  # done by tcv.download, not by a program
    if manager == PIP:
        return [sys.executable, "-m", "pip", "install", "--upgrade", package]
    if manager == PIP_APARTE:
        return ["pip", "install", package, "in", "<ambiente>"]  # fatto da _pip_aparte, che sa la cartella
    if manager == NPM_APARTE:
        npm = which("npm")
        return [npm, "install", "--ignore-scripts", *package.split(), "in", "<cartella>"] if npm else None
    exe = which(manager)
    if not exe:
        return None
    if manager == WINGET:
        return [exe, "install", "--id", package, "--exact", "--silent",
                "--accept-package-agreements", "--accept-source-agreements"]
    if manager == BREW:
        return [exe, "install", package]
    if manager == NPM:
        return [exe, "install", "--global", "--ignore-scripts", "--no-fund", "--no-audit", package]
    return None


def metodo(nome: str) -> tuple[str, str, list[str]] | None:
    """Come `tcv setup` installerebbe da solo lo strumento su questo computer: (gestore, pacchetto, comando),
    nell'ordine di MANAGERS (prima pip, poi lo scaricamento di TCV, poi winget o brew, poi npm); None se qui
    va installato a mano."""
    if nome == "pysa" and current_os() == "windows":
        return None  # not supported natively
    pkgs = dict(PACKAGES.get(nome, {}))
    if download.available(nome):
        fonte = download.CATALOG[nome]
        pkgs[DOWNLOAD] = (f"powershellgallery.com/{fonte.galleria}" if fonte.galleria
                          else f"github.com/{fonte.repo}")
    for manager in MANAGERS[current_os()]:
        if manager not in pkgs:
            continue
        cmd = _command(manager, nome if manager == DOWNLOAD else pkgs[manager])
        if cmd and manager == PIP_APARTE:
            cmd[-1] = str(venv_dir(nome, scrivi=True))
        if cmd and manager == NPM_APARTE:
            cmd[-1] = str(node_dir(nome, scrivi=True))
        if cmd:
            return manager, pkgs[manager], cmd
    return None


def plan(only: list[str] | None = None) -> list[Step]:
    """Steps for every missing tool (or only the requested ones)."""
    os_name = current_os()
    if only:  # trivy-immagini e' trivy: si installa quello
        only = list(dict.fromkeys([*only, *(_PROGRAMMA[n] for n in only if n in _PROGRAMMA)]))
    steps = []
    for tool in all_tools():
        if only and tool.name not in only:
            continue
        if tool.name == "pysa" and os_name == "windows":
            continue  # not supported natively
        state, _ = tool.availability()
        da_completare = state is ToolState.OK and (only or tool.completa_sempre) and tool.da_completare()
        if state is not ToolState.MISSING and not da_completare:
            continue
        come = None if tool.name in _PROGRAMMA else metodo(tool.name)
        steps.append(Step(tool.name, *come, tool.install_hint()) if come
                     else Step(tool.name, None, None, None, tool.install_hint()))
    # trivy-immagini manca perche' manca trivy: basta il passo di trivy (se no resta il suo consiglio, Docker)
    da_fare = {s.tool for s in steps}
    return [s for s in steps if _PROGRAMMA.get(s.tool) not in da_fare]


# strumenti che sono un altro programma gia' nell'elenco: si installano con il nome di quello
_PROGRAMMA = {"trivy-immagini": "trivy"}


def consiglio(nome: str, altro: str) -> str:
    """Il consiglio d'installazione di uno strumento: prima `tcv setup --only <nome>` se TCV lo installa da solo su
    questo computer, poi gli altri modi (`altro`, gia' nella lingua in uso)."""
    nome = _PROGRAMMA.get(nome, nome)
    primo = f"tcv setup --only {nome}"
    if metodo(nome) is None or altro.startswith(primo):
        return altro
    return tr("{primo}; oppure {altro}", primo=primo, altro=altro) if altro else primo


def come_installare(nomi: list[str]) -> tuple[list[str], dict[str, str]]:
    """Dei nomi dati (strumenti mancanti): quelli che `tcv setup` installa da solo su questo computer, e per
    gli altri come si fa a mano (clippy vuole Rust). I nomi gia' installati o che qui non hanno senso (pysa su
    Windows) non compaiono."""
    passi = {s.tool: s for s in plan(nomi)} if nomi else {}
    auto, mano = [], {}
    for n in nomi:
        passo = passi.get(n) or passi.get(_PROGRAMMA.get(n, n))  # trivy-immagini senza trivy: si installa trivy
        if passo is None:
            continue
        if passo.automatic:
            auto.append(passo.tool)
        else:
            mano[n] = passo.manual_hint
    return list(dict.fromkeys(auto)), mano


def _ask(question: str) -> bool:
    try:
        return input(tr("{domanda} [s/N] ", domanda=question)).strip().lower() in ("s", "si", "y", "yes")
    except EOFError:
        return False


def execute(steps: list[Step], assume_yes: bool = False, dry_run: bool = False,
            runner=None) -> dict[str, str]:
    """Run the installation steps. Returns tool -> outcome."""
    runner = runner or (lambda cmd: subprocess.run(cmd, check=False).returncode)  # tcv: ignore[B603] lista di argomenti, senza shell
    results: dict[str, str] = {}
    for s in steps:
        if not s.automatic:
            results[s.tool] = "manuale"
            continue
        shown = " ".join(s.command or [])
        if dry_run:
            results[s.tool] = f"da eseguire: {shown}"
            continue
        if not assume_yes and not _ask(tr("Installare {strumento} con {gestore} ({pacchetto})?", strumento=s.tool,
                                          gestore=s.manager, pacchetto=s.package)):
            results[s.tool] = "saltato"
            continue
        if s.manager == DOWNLOAD:
            results[s.tool] = _download(s.tool)
            continue
        if s.manager == PIP_APARTE:
            results[s.tool] = _pip_aparte(s.tool, s.package or s.tool, runner)
            continue
        if s.manager == NPM_APARTE:
            results[s.tool] = _npm_aparte(s.tool, s.package or s.tool, runner)
            continue
        print(f"\n$ {shown}", flush=True)
        code = runner(s.command)
        results[s.tool] = "installato" if code == 0 else f"errore (codice {code})"
    return results


def _pip_aparte(tool: str, package: str, runner) -> str:
    """Ambiente virtuale solo per questo strumento, poi pip install li' dentro."""
    venv = venv_dir(tool, scrivi=True)
    for cmd in ([sys.executable, "-m", "venv", str(venv)],
                [_venv_python(venv), "-m", "pip", "install", "--upgrade", "--disable-pip-version-check", package]):
        print(f"\n$ {' '.join(cmd)}", flush=True)
        code = runner(cmd)
        if code != 0:
            return f"errore (codice {code})"
    return f"installato a parte in {venv}"


def _npm_aparte(tool: str, pacchetti: str, runner) -> str:
    """npm install in una cartella solo per questo strumento, senza eseguire gli script dei pacchetti."""
    import json as _json
    cartella = node_dir(tool, scrivi=True)
    cartella.mkdir(parents=True, exist_ok=True)
    manifesto = cartella / "package.json"
    if not manifesto.is_file():
        manifesto.write_text(_json.dumps({"name": f"tcv-{tool}", "private": True}) + "\n", encoding="utf-8")
    npm = which("npm") or "npm"
    cmd = [npm, "install", "--prefix", str(cartella), "--ignore-scripts", "--no-fund", "--no-audit", *pacchetti.split()]
    print(f"\n$ {' '.join(cmd)}", flush=True)
    code = runner(cmd)
    return f"installato a parte in {cartella}" if code == 0 else f"errore (codice {code})"


def _download(tool: str) -> str:
    fonte = download.CATALOG[tool]
    print(tr("\nScarico {strumento} da {fonte} ...", strumento=tool,
             fonte='powershellgallery.com/' + fonte.galleria if fonte.galleria else 'github.com/' + fonte.repo),
          flush=True)
    try:
        info = download.install(tool)
    except download.DownloadError as exc:
        return f"errore: {exc}"
    return f"scaricato {info['versione']} (impronta controllata) in {info['percorso']}"


# Gli esiti di execute() restano in italiano (si confrontano: "installato", "errore..."); esito() li scrive
# nella lingua in uso, solo per mostrarli.
_ESITI = (
    (r"installato a parte in (?P<cartella>.+)", "installed separately in {cartella}"),
    (r"scaricato (?P<versione>\S+) \(impronta controllata\) in (?P<percorso>.+)",
     "downloaded {versione} (checksum verified) to {percorso}"),
    (r"errore \(codice (?P<codice>-?\d+)\)", "error (exit code {codice})"),
    (r"errore: (?P<errore>.*)", "error: {errore}"),
    (r"da eseguire: (?P<comando>.*)", "to run: {comando}"),
    (r"installato", "installed"),
    (r"manuale", "manual"),
    (r"saltato", "skipped"),
)


def esito(testo: str) -> str:
    """Un esito di execute() (o di download.install) per una persona, nella lingua in uso."""
    import re
    if not inglese():
        return testo
    for modello, inglese_ in _ESITI:
        m = re.fullmatch(modello, testo, re.S)
        if m:
            return inglese_.format(**m.groupdict())
    return testo


# ------------------------------------------------------------------ quanto si scarica
# MB da scaricare. Per i programmi scaricati da TCV (o da winget e brew, che prendono gli stessi): la release di
# dicembre 2026, per Windows x64, Linux x64 e macOS arm64 (None: non c'e' per quel sistema). Per pip e npm una
# stima del pacchetto con le sue dipendenze. Servono solo a dire quanto si scarica prima di chiedere: una versione
# nuova puo' pesare un po' di piu' o di meno.
_MB_RELEASE: dict[str, tuple[float | None, float | None, float | None]] = {
    "gitleaks": (8.4, 8.2, 7.9), "trivy": (54.3, 53.1, 50.1), "osv-scanner": (64.2, 62.9, 60.4),
    "hadolint": (79.9, 51.4, 95.7), "opengrep": (44.3, 162.0, 176.1), "shellcheck": (2.1, 2.0, 9.5),
    "golangci-lint": (16.0, 15.7, 15.0), "pmd": (135.3, 135.3, 135.3), "spotbugs": (16.0, 15.9, 15.9),
    "phpstan": (None, 32.7, 32.7), "psalm": (None, 82.0, 82.0), "cppcheck": (25.0, None, None),
    "capa": (36.1, 47.6, 36.0), "zizmor": (9.3, 10.3, 9.5), "actionlint": (2.5, 2.4, 2.2),
    "psscriptanalyzer": (14.7, 14.7, 14.7), "swiftlint": (28.5, 67.1, 12.0), "squawk": (20.1, 24.8, 16.7),
    "lychee": (6.9, 7.6, 7.0), "detekt": (98.9, 98.9, 98.9), "trufflehog": (78.9, 36.9, 77.2),
    "kube-linter": (16.9, 16.5, 15.3),
}
_MB_PACCHETTI = {"bandit": 1, "ruff": 11, "pip-audit": 3, "checkov": 80, "mypy": 12, "vulture": 1,
                 "flawfinder": 1, "pysa": 47, "eslint": 15, "tsc": 5, "jscpd": 10, "pyright": 6, "flow-js": 1}


def peso_mb(passo: Step) -> float | None:
    """Circa quanti MB scarica il passo (None se non c'e' una stima)."""
    if passo.manager in (PIP, PIP_APARTE, NPM, NPM_APARTE):
        return _MB_PACCHETTI.get(passo.tool)
    valori = _MB_RELEASE.get(passo.tool)
    sistemi = ("windows", "linux", "macos")
    return valori[sistemi.index(current_os())] if valori and current_os() in sistemi else None


def _mb(x: float) -> str:
    return f"{x:.0f} MB" if x >= 10 else f"{x:.1f} MB"


def _totale(passi: list[Step]) -> str:
    """«circa 42 MB», con quelli senza stima se ce ne sono; "" se non se ne sa niente."""
    pesi = [peso_mb(s) for s in passi]
    noti = [x for x in pesi if x is not None]
    if not noti:
        return ""
    testo = tr("circa {mb}", mb=_mb(sum(noti)))
    ignoti = len(pesi) - len(noti)
    return testo + (tr(", piu' {n} senza stima", n=ignoti) if ignoti else "")


# ------------------------------------------------------------------ cosa serve
def applicabili(radice, non_fidato: bool = False) -> list[str]:
    """Gli strumenti che servono a questa cartella (installati o no): quelli che la verifica userebbe, secondo i
    suoi file e il suo .tcv.toml."""
    from tcv.config import load_config
    from tcv.context import build_context
    cfg = load_config(radice, untrusted=non_fidato)
    ctx = build_context(radice, exclude=cfg.exclude)
    out = []
    for tool in all_tools():
        if tool.name in cfg.disable or (non_fidato and tool.runs_project_code):
            continue
        try:
            if tool.applicable(ctx)[0]:
                out.append(tool.name)
        except Exception:  # un adattatore che sbaglia qui non deve fermare tcv setup
            continue
    return out


def utili_ai_progetti() -> tuple[list[str], int]:
    """(strumenti che servono ai progetti seguiti, quanti progetti). Per una cartella raggiungibile si guardano i
    file di oggi (cosi' contano anche gli strumenti arrivati dopo l'ultima verifica); per una in rete o che non c'e'
    piu', gli strumenti mancanti della sua ultima verifica."""
    from pathlib import Path

    from tcv import progetti
    elenco, _ = progetti.carica()
    nomi: list[str] = []
    for pr in elenco:
        percorso = Path(pr["percorso"])
        if percorso.is_dir() and not progetti.in_rete(percorso):
            trovati = applicabili(percorso, bool(pr.get("non_fidato")))
        else:
            trovati = progetti.riassunto(progetti.dati(pr), percorso).get("mancanti") or []
        nomi += [n for n in trovati if n not in nomi]
    return nomi, len(elenco)


def installabili_dei_progetti(righe) -> list[str]:
    """Dai riassunti dei progetti (progetti.riassunto): gli strumenti che mancano e che tcv setup installa da solo,
    una volta sola, nell'ordine in cui compaiono."""
    out: list[str] = []
    for r in righe:
        out += [n for n in (r.get("installabili") or []) if n not in out]
    return out


# ------------------------------------------------------------------ tcv setup


def passo_aggiornamento(strumento: str) -> Step | None:
    """Il passo che aggiorna uno strumento installato con pip o npm: lo stesso dell'installazione (pip install
    --upgrade; npm install dei pacchetti senza versione prende l'ultima, quelli con un intervallo l'ultima dentro)."""
    come = metodo(strumento)
    if come is None or come[0] not in (PIP, PIP_APARTE, NPM_APARTE):
        return None
    return Step(strumento, *come)


def _aggiorna(args, only: list[str] | None) -> int:
    """tcv setup --aggiorna: versioni nuove degli strumenti scaricati da TCV (GitHub) e di quelli installati con
    pip e npm (PyPI, registro npm). Una domanda sola per tutto."""
    from tcv import aggiornamenti
    impronte, rotti = _impronte_e_rotti(args, only)
    nuovi = _nuovi_su_github(only)
    pacchetti = aggiornamenti.per_strumento(aggiornamenti.da_aggiornare(rete=True, solo=only))
    if impronte and args.dry_run:
        print(tr("(--dry-run: nessuna impronta scritta)"))
    if not nuovi and not pacchetti and not rotti:
        if not impronte:
            print(tr("Gli strumenti di TCV sono all'ultima versione."))
        return 0
    nuovi = _stampa_aggiornamenti(nuovi, rotti, pacchetti)
    if args.dry_run:
        return 0
    n = len(nuovi) + len(pacchetti)
    if not args.yes and not _ask(tr("Aggiornare questi {n} strumenti?", n=n) if n > 1 else
                                 tr("Aggiornare {strumento}?", strumento=next(iter({**nuovi, **pacchetti})))):
        return 0
    return 1 if _esegui_aggiornamenti(nuovi, pacchetti) else 0


def _impronte_e_rotti(args, only: list[str] | None) -> tuple[dict[str, str], dict[str, str]]:
    """Le impronte che mancano (scaricati prima che TCV le tenesse) si registrano senza riscaricare; gli eseguibili
    diversi da quelli pubblicati o cambiati dopo l'installazione (rotti) si riscaricano."""
    impronte = download.registra_impronte(only, scrivi=not args.dry_run)
    for tool, esito_impronta in sorted(impronte.items()):
        print(f"  {tool:<16} " + _impronta_detta(tool, esito_impronta))
    rotti = {t: tr("non e' l'eseguibile pubblicato: si riscarica") for t, e in impronte.items()
             if e == "diverso dalla release"}
    rotti.update({t: tr("cambiato dopo l'installazione: si riscarica") for t, s in download.verifica_integrita().items()
                  if s == "alterato" and (not only or t in only)})
    return impronte, rotti


def _nuovi_su_github(only: list[str] | None) -> dict:
    """Le versioni nuove su GitHub degli strumenti scaricati; senza rete nessuna, con una riga che lo dice."""
    try:
        return {t: v for t, v in download.aggiornamenti().items() if not only or t in only}
    except Exception as exc:  # la rete puo' mancare: si fa cio' che si puo'
        print(tr("Versioni nuove su GitHub non controllate ({errore})", errore=exc))
        return {}


def _stampa_aggiornamenti(nuovi: dict, rotti: dict[str, str], pacchetti: dict) -> dict:
    """Una riga per strumento; restituisce gli scaricati da TCV da aggiornare, rotti compresi."""
    for tool, (ora, ultima) in sorted(nuovi.items()):
        print(f"  {tool:<16} {ora} -> {ultima}")
    for tool, perche in sorted(rotti.items()):
        print(f"  {tool:<16} {perche}")
    nuovi = {**{t: ("", "") for t in rotti}, **nuovi}  # si scaricano allo stesso modo
    for tool, voci in sorted(pacchetti.items()):
        print(f"  {tool:<16} " + ", ".join(f"{v.pacchetto} {v.installata} -> {v.ultima}" for v in voci))
    return nuovi


def _esegui_aggiornamenti(nuovi: dict, pacchetti: dict) -> int:
    """Riscarica da GitHub e aggiorna con pip e npm; restituisce quanti errori."""
    errori = 0
    for tool in sorted(nuovi):
        try:
            info = download.install(tool)
            print(f"  {tool:<16} " + tr("aggiornato a {versione} (impronta controllata)", versione=info['versione']))
        except download.DownloadError as exc:
            errori += 1
            print(f"  {tool:<16} " + tr("errore: {errore}", errore=exc))
    passi = [p for p in (passo_aggiornamento(t) for t in sorted(pacchetti)) if p]
    for tool, outcome in execute(passi, assume_yes=True).items():
        errori += outcome.startswith("errore")
        print(f"  {tool:<16} {esito(outcome)}")
    return errori


def _impronta_detta(tool: str, esito_impronta: str) -> str:
    if esito_impronta == "uguale alla release":
        return tr("impronta registrata: e' l'eseguibile pubblicato nella release (impronta di GitHub)")
    if esito_impronta == "dal file installato":
        return tr("impronta registrata dal file installato (la release ha solo quella dell'archivio; per confrontarlo "
                  "va riscaricato: tcv strumenti.scarica strumenti={strumento})", strumento=tool)
    return tr("impronta non registrata: l'eseguibile non e' quello della release")


def righe_versioni_nuove(rete: bool) -> list[str]:
    """Per tcv dottore e tcv setup: una riga per strumento installato con pip o npm che ha una versione nuova, con
    il comando che lo aggiorna. Senza `rete` solo cio' che e' gia' in cache; mai un errore."""
    from tcv import aggiornamenti
    try:
        voci = aggiornamenti.per_strumento(aggiornamenti.da_aggiornare(rete=rete))
    except Exception:  # un controllo in piu': non deve mai fermare niente
        return []
    return [f"{tool:<16} " + ", ".join(f"{v.pacchetto} {v.installata} -> {v.ultima}" for v in elenco)
            + f" ({elenco[0].comando})" for tool, elenco in sorted(voci.items())]


def _quali(args, only: list[str] | None) -> tuple[list[str] | None, str]:
    """(nomi da dare a plan(), per chi). --only: quelli; --all: tutti (None); cartelle date: quelli che servono a
    loro; senza niente (o con --progetti): quelli che servono ai progetti seguiti, se ce ne sono, se no alla
    cartella corrente."""
    from pathlib import Path
    if only:
        return only, ""
    if getattr(args, "all", False):
        return None, ""
    cartelle = [Path(c) for c in (getattr(args, "cartelle", None) or [])]
    if not cartelle:
        nomi, n = utili_ai_progetti()
        if n or getattr(args, "progetti", False):
            return nomi, tr("ai {n} progetti seguiti", n=n) if n != 1 else tr("al progetto seguito")
        cartelle = [Path(".")]
    nomi = []
    for c in cartelle:
        if not c.is_dir():
            raise ValueError(tr("tcv setup: {cartella} non e' una cartella", cartella=c))
        nomi += [n for n in applicabili(c) if n not in nomi]
    dove = ", ".join(str(c.resolve()) for c in cartelle)
    return nomi, tr("a {cartella}", cartella=dove)


def comando(args, only: list[str] | None) -> int:
    """tcv setup: installa gli strumenti che mancano e servono (ai progetti seguiti o alle cartelle date; con --all
    tutti, con --only quelli), con quanto pesano e una domanda sola."""
    if getattr(args, "aggiorna", False):
        return _aggiorna(args, only)
    try:
        nomi, dove = _quali(args, only)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    steps = plan(nomi) if nomi is None or nomi else []  # plan([]) vorrebbe dire tutti
    if not steps:
        print(tr("Gli strumenti che servono {dove} ci sono gia'.", dove=dove) if dove else
              tr("Tutti gli strumenti applicabili a questo sistema sono gia' installati."))
        _stampa_versioni_nuove()
        return 0
    auto = [s for s in steps if s.automatic]
    totale = _stampa_piano(steps, auto, dove)
    _stampa_versioni_nuove()
    if not auto:
        return 0
    if not args.yes and not args.dry_run:
        domanda = (tr("Installare questi {n} strumenti?", n=len(auto)) if len(auto) > 1 else
                   tr("Installare {strumento}?", strumento=auto[0].tool))
        if not _ask(f"{domanda[:-1]} ({totale})?" if totale else domanda):
            return 0
    print()
    return _installa(steps, args.dry_run)


def _stampa_piano(steps: list[Step], auto: list[Step], dove: str) -> str:
    """Gli strumenti che mancano, con quanto pesano o come installarli a mano; restituisce il peso totale."""
    manual = [s for s in steps if not s.automatic]
    if dove:
        print(tr("Strumenti che servono {dove} e mancano su questo computer: {n}\n", dove=dove, n=len(steps)))
    else:
        print(tr("Sistema: {sistema} - strumenti mancanti: {n}\n", sistema=current_os(), n=len(steps)))
    for s in auto:
        peso = peso_mb(s)
        print(f"  {s.tool:<16} {_mb(peso) if peso is not None else '?':>8}  {s.manager}: {s.package}")
    for s in manual:
        print(f"  {s.tool:<16} {'':>8}  " + tr("manuale: {come}", come=s.manual_hint))
    totale = _totale(auto)
    if auto and totale:
        print("\n" + tr("Da scaricare: {totale}.", totale=totale))
    if dove:
        print(tr("(tcv setup --all: tutti gli strumenti che mancano su questo computer)"))
    return totale


def _installa(steps: list[Step], dry_run: bool) -> int:
    """Esegue i passi e stampa l'esito di ognuno; 1 se uno e' fallito."""
    results = execute(steps, assume_yes=True, dry_run=dry_run)
    print(tr("\nEsito:"))
    for tool, outcome in results.items():
        print(f"  {tool:<16} {esito(outcome)}")
    if any(o == "installato" for o in results.values()):
        print(tr("\nSe un programma risulta ancora mancante, chiudere e riaprire il terminale "
                 "(il PATH si aggiorna solo nelle nuove finestre), poi: tcv tools"))
    return 1 if any(o.startswith("errore") for o in results.values()) else 0


def _stampa_versioni_nuove() -> None:
    righe = righe_versioni_nuove(rete=True)
    if righe:
        print(tr("\nVersioni nuove:"))
        for r in righe:
            print("  " + r)
