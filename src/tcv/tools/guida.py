"""Strumento interno `guida`: il programma rispetta il sistema dei comandi?

Controlla, da fuori, un programma fatto seguendo il sistema dei comandi: la
pagina per l'AI, i lanciatori, e poi il comando da terminale vero, lanciato su
una cartella di dati vuota e provvisoria: `commands`, `describe` di ogni
comando, `status`/`stato`, `events`/`eventi`, `inspect`, i messaggi d'errore e
l'uscita `--json`. Non conosce i comandi del programma: prova solo cio' che vale
per tutti.

Due versioni della specifica:
- **v8, THE COMMAND**: i nomi fissi e i messaggi sono in inglese (`status`,
  `events`, `unknown command; see "commands"`...). Se il progetto ha
  `conformance.json` e la variabile `TCV_COMMAND_CHECK` indica il controllo
  ufficiale (`conformance/check.py` di THE COMMAND), si usa quello.
- **v7, la GUIDA in italiano**: i testi esatti si controllano nei programmi in
  italiano; negli altri solo i formati che non dipendono dalla lingua.
La versione si riconosce dall'ultima riga di `commands`.

Programmi con un motore sempre acceso (2.20): se `status` (`stato` nella v7)
risponde che il motore e' spento, `status`, `status --json` e `inspect` non si
possono provare e
lo strumento lo dice con un avviso informativo invece di segnarli come errori.

Lancia il programma, quindi esegue codice del progetto: con --untrusted non
parte.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.runner import run, which
from tcv.tools.base import Tool
from tcv.lingua import M_, N_, tr

ID = re.compile(r"^[a-z]+\.[a-z_]+$")
RIGA_COMANDO = re.compile(r"^!?[a-z]+\.[a-z_]+  \S")
TIPI = {"string", "integer", "number", "boolean", "object", "list"}
# I testi fissi delle due versioni della specifica (v7: GUIDA in italiano; v8: THE COMMAND, in inglese).
TESTI: dict[int, dict[str, Any]] = {
    7: {"non_comandi": "Non sono comandi (serve una persona): ",
        "e1": "cosa.inventata: comando sconosciuto; vedi «commands»",
        "e2": ": parametro_inventato: parametro sconosciuto; va bene: ", "e3": r": \S+: dato niente, va bene: .+",
        "e9": "inspect: cosa_che_non_c_e: niente «cosa_che_non_c_e» qui; c'è: ",
        "non_vale": " non vale per ", "annulla": "non si può annullare", "esempio": "esempio: ",
        "ultimo": r"ultimo evento: \d+", "ultimo_testo": "ultimo evento: <n>", "status": "stato", "events": "eventi",
        "after": "--dopo", "list": "elenco", "read": "leggi", "settings": "impostazioni",
        "errore_json": {"ok", "errore", "riga", "parametro"},
        "chiavi": {"id", "sommario", "parametri", "esempio", "lettura", "irreversibile", "note", "campi"},
        "stato_json": ["programma", "versione", "aree", "impostazioni", "saltati", "motore", "ultimo_evento"],
        "summary": "sommario", "params": "parametri", "example": "esempio", "read_key": "lettura",
        "irreversible": "irreversibile", "required": "obbligatorio", "type": "tipo"},
    8: {"non_comandi": "Not commands (a person is needed): ",
        "e1": 'cosa.inventata: unknown command; see "commands"',
        "e2": ": parametro_inventato: unknown parameter; accepted: ", "e3": r": \S+: given nothing, accepted: .+",
        "e9": 'inspect: cosa_che_non_c_e: no "cosa_che_non_c_e" here; there is: ',
        "non_vale": " does not apply to ", "annulla": "cannot be undone", "esempio": "example: ",
        "ultimo": r"last event: \d+", "ultimo_testo": "last event: <n>", "status": "status", "events": "events",
        "after": "--after", "list": "list", "read": "read", "settings": "settings",
        "errore_json": {"ok", "error", "line", "param"},
        "chiavi": {"id", "summary", "params", "example", "read", "irreversible", "notes", "fields"},
        "stato_json": ["program", "version", "areas", "settings", "skipped", "engine", "last_event"],
        "summary": "summary", "params": "params", "example": "example", "read_key": "read",
        "irreversible": "irreversible", "required": "required", "type": "type"},
}
PARTI = [  # 2.18, nell'ordine
    ("da dove si comincia", r"da dove si comincia|dove si comincia|come si comincia"),
    ("i sette verbi", r"verbi"),
    ("i comandi che fanno il grosso del lavoro", r"comandi"),
    ("uno script run", r"script|\brun\b"),
    ("cosa sapere", r"cosa sapere"),
    ("dove sta lo stato", r"dove sta lo stato|stato su disco|dove stanno i dati"),
    ("scelte di questo programma", r"scelte di questo programma"),
]
PARTI_EN = [  # 2.18 della v8, programmi in inglese
    ("where to start", r"where to start"),
    ("the seven verbs", r"verbs"),
    ("the commands that do most of the work", r"commands"),
    ("a run script", r"script|\brun\b"),
    ("good to know", r"good to know"),
    ("where the state lives", r"where the state lives"),
    ("choices of this program", r"choices of this program"),
]
ITALIANO = re.compile(r"cosa sapere|da dove si comincia|scelte di questo programma")
INGLESE = re.compile(r"good to know|choices of this program")  # titoli della v8: «where to start» da solo no


def uso(nome: str, versione: int = 7) -> str:
    if versione == 8:
        return (f"usage: {nome} commands | describe <command> | [exec] <command> name=value … | run <file|-> | "
                f"inspect <path> | status | events")
    return (f"uso: {nome} commands | describe <comando> | [exec] <comando> nome=valore … | run <file|-> | "
            f"inspect <percorso> | stato | eventi")


# dopo i sette verbi il programma puo' elencare i suoi (2.21: «py <file|->»)
_ALTRI_VERBI = re.compile(r"(?: \| [a-z]+(?: <[^>]*>)?)*")


def e8_ok(nome: str, riga: str, versione: int | None = None) -> bool:
    """La riga e' un E8 (2.9): «<nome>: <cosa non va>; uso: …» (v7) o «…; usage: …» (v8), con eventuali verbi
    in piu' in fondo. Senza versione va bene l'una o l'altra."""
    if not riga.startswith(f"{nome}: "):
        return False
    for v in ([versione] if versione else [7, 8]):
        u = f"; {uso(nome, v)}"
        if u in riga and _ALTRI_VERBI.fullmatch(riga.split(u, 1)[1]):
            return True
    return False


def motore_spento(nome: str, codice: int, err: str) -> bool:
    """2.20: il programma ha un motore e il motore e' spento (E8 che lo dice)."""
    riga = _ultima(err).lower()
    return codice == 1 and riga.startswith(f"{nome}: ") and bool(
        re.search(r"motore[^;]*\b(spento|non (e'|è) acceso|non risponde)|engine[^;]*\b(off|not running)", riga))


def lanciatori(root: Path) -> list[str]:
    """Nomi brevi dei lanciatori del sistema dei comandi nella radice (<nome>.cmd / <nome>.sh)."""
    nomi = set()
    for p in [*root.glob("*.cmd"), *root.glob("*.sh")]:
        try:
            testo = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if "senza finestra" in testo or "without a window" in testo or re.search(r"_PYTHON\b", testo):
            nomi.add(p.stem)
    return sorted(nomi)


def _f(rule: str, msg: str, path: str | None, sev: Severity = Severity.LOW) -> Finding:
    return Finding(tool="guida", rule_id=rule, message=msg, severity=sev, category=Category.QUALITY, path=path)


# --------------------------------------------------------------- statico
def controlla_file(root: Path, nome: str) -> list[Finding]:
    agents = root / "AGENTS.md"
    if not agents.is_file():
        return [_f("guida-agents", M_("2.18: manca AGENTS.md nella radice, la pagina da cui un'AI comincia"), None,
                   Severity.MEDIUM)]
    testo = agents.read_text(encoding="utf-8", errors="replace")
    titoli = [t.lower() for t in re.findall(r"^#{2,3}\s+(.+)$", testo, re.M)]
    italiano = any(ITALIANO.search(t) for t in titoli)
    inglese = not italiano and any(INGLESE.search(t) for t in titoli)
    out: list[Finding] = []
    if italiano or inglese:
        out += _parti(titoli, PARTI if italiano else PARTI_EN)
        if not re.search(rf"\b{re.escape(nome.upper())}_DATA\b", testo) or "--data" not in testo:
            out.append(_f("guida-agents", M_("2.18: AGENTS.md deve dire dove sta lo stato, con --data e {variabile}",
                                             variabile=f"{nome.upper()}_DATA"), "AGENTS.md"))
    if not all(v in testo for v in ("commands", "describe")) or not ("status" in testo or "stato" in testo):
        out.append(_f("guida-agents", M_("2.18: AGENTS.md deve dire di cominciare da status (stato nella v7), poi "
                                         "commands, poi describe"), "AGENTS.md"))
    for altro in ("CLAUDE.md", "README.md"):
        p = root / altro
        if altro == "CLAUDE.md" and not p.is_file():
            continue  # spesso resta sul PC di chi lavora e non va nel repository: conta solo se c'e'
        if not p.is_file() or "AGENTS.md" not in p.read_text(encoding="utf-8", errors="replace"):
            out.append(_f("guida-rimandi", M_("2.18: {file} deve avere una riga che rimanda ad AGENTS.md", file=altro),
                          altro if p.is_file() else None))
    return out


def _parti(titoli: list[str], parti=PARTI) -> list[Finding]:
    out, pos = [], -1
    for nome_parte, schema in parti:
        trovati = [i for i, t in enumerate(titoli) if re.search(schema, t)]
        dopo = [i for i in trovati if i > pos]
        if not trovati:
            out.append(_f("guida-agents", M_("2.18: AGENTS.md non ha la parte «{parte}»", parte=nome_parte),
                          "AGENTS.md"))
        elif not dopo:
            out.append(_f("guida-agents", M_("2.18: in AGENTS.md la parte «{parte}» e' fuori ordine",
                                             parte=nome_parte), "AGENTS.md"))
        else:
            pos = dopo[0]
    return out


def controlla_lanciatori(root: Path, nome: str, ctx: ProjectContext) -> list[Finding]:
    out: list[Finding] = []
    cmd, sh = root / f"{nome}.cmd", root / f"{nome}.sh"
    for p in (cmd, sh):
        if not p.is_file():
            out.append(_f("guida-lanciatori", M_("2.16: manca il lanciatore {nome}", nome=p.name), None,
                          Severity.MEDIUM))
    if cmd.is_file():
        t = cmd.read_text(encoding="utf-8", errors="replace")
        python = "python" in t.lower()
        if "%*" not in t or (python and f"{nome.upper()}_PYTHON" not in t.upper()):
            out.append(_f("guida-lanciatori", M_("2.16: {nome} deve passare %* e accettare {variabile}", nome=cmd.name,
                                                 variabile=f"{nome.upper()}_PYTHON") if python
                          else M_("2.16: {nome} deve passare %*", nome=cmd.name), cmd.name))
    if sh.is_file():
        raw = sh.read_bytes()
        if not raw.startswith(b"#!/bin/sh") or b"\r" in raw or b'"$@"' not in raw:
            out.append(_f("guida-lanciatori", M_("2.16: {nome} deve cominciare con #!/bin/sh, avere a capo LF e "
                                                 "passare \"$@\"", nome=sh.name), sh.name))
    attr = root / ".gitattributes"
    righe = attr.read_text(encoding="utf-8", errors="replace") if attr.is_file() else ""
    if "*.cmd text eol=crlf" not in righe or "*.sh text eol=lf" not in righe:
        out.append(_f("guida-lanciatori", M_("2.16: .gitattributes deve avere «*.cmd text eol=crlf» e «*.sh text "
                                             "eol=lf»"), ".gitattributes" if attr.is_file() else None))
    git = which("git")
    if sh.is_file() and ctx.is_git_repo and git:
        res = run([git, "ls-files", "-s", sh.name], cwd=root, timeout=60)
        if res.returncode == 0 and res.stdout and not res.stdout.startswith("100755"):
            out.append(_f("guida-lanciatori", M_("2.16: {nome} non e' eseguibile in git: git update-index --chmod=+x "
                                                 "{nome}", nome=sh.name), sh.name))
    return out


# -------------------------------------------------------------- dinamico
def _porta_libera() -> int:
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class Terminale:
    """Il comando da terminale del programma, lanciato come processo vero su dati provvisori.

    Un programma con un motore sempre acceso (2.20) non deve mai raggiungere il motore vero della persona: la
    variabile della porta (<NOME>_PORT e quella dichiarata in conformance.json) punta sempre a una porta libera.
    Se conformance.json descrive il motore, se ne avvia uno di prova su quella porta e sui dati provvisori."""

    def __init__(self, root: Path, nome: str, dati: Path, timeout: int):
        self.root, self.nome, self.dati, self.timeout = root, nome, dati, timeout
        self.windows = sys.platform.startswith("win")
        self.lanciatore = root / (f"{nome}.cmd" if self.windows else f"{nome}.sh")
        self.base = self._base(self.lanciatore)
        self.env = {f"{nome.upper()}_PYTHON": sys.executable, f"{nome.upper()}_DATA": str(dati)}
        self.motore_cfg: dict = {}
        try:
            cfg = json.loads((root / "conformance.json").read_text(encoding="utf-8"))
            self.motore_cfg = cfg.get("engine") or {} if isinstance(cfg, dict) else {}
        except (OSError, ValueError):
            pass
        self.porta = _porta_libera()
        for var in {f"{nome.upper()}_PORT", str(self.motore_cfg.get("port_env") or f"{nome.upper()}_PORT")}:
            self.env[var] = str(self.porta)
        if self.motore_cfg.get("data_env"):
            self.env[str(self.motore_cfg["data_env"])] = str(dati)
        self._motore: subprocess.Popen | None = None

    def _base(self, lanciatore: Path) -> list[str]:
        return ["cmd", "/c", str(lanciatore)] if self.windows else [shutil.which("sh") or "/bin/sh", str(lanciatore)]

    def avvia_motore(self, attesa: float = 45) -> str | None:
        """Avvia il motore di prova (conformance.json, chiave engine). None se e' partito, se no il perche'."""
        nome = self.motore_cfg.get("launcher")
        if not nome:
            return "conformance.json non descrive il motore"
        lanciatore = self.root / (f"{nome}.cmd" if self.windows else f"{nome}.sh")
        if not lanciatore.is_file():
            return f"manca {lanciatore.name}"
        import time

        from tcv.runner import ambiente_pulito
        pronto = str(self.motore_cfg.get("ready") or f"{self.nome} engine on")
        self._motore = subprocess.Popen(  # tcv: ignore[B603] il lanciatore del programma verificato, lista senza shell
            self._base(lanciatore), cwd=self.root, env={**ambiente_pulito(), **self.env}, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace",
            start_new_session=not self.windows)
        # Le righe si leggono in un thread: una lettura diretta resterebbe bloccata per sempre se il motore non
        # stampa niente e non si chiude.
        import queue
        import threading
        righe: queue.Queue[str] = queue.Queue()
        uscita = self._motore.stdout

        def leggi() -> None:
            for riga in uscita or []:
                righe.put(riga)
            righe.put("")

        threading.Thread(target=leggi, daemon=True).start()
        fine = time.monotonic() + attesa
        while time.monotonic() < fine:
            try:
                riga = righe.get(timeout=max(0.1, fine - time.monotonic()))
            except queue.Empty:
                break
            if riga.startswith(pronto):
                return None
            if not riga:  # il motore si e' chiuso
                break
        self.ferma_motore()
        return "il motore di prova non e' partito (mancano le sue librerie, o non stampa la riga di pronto)"

    def ferma_motore(self) -> None:
        if self._motore is not None:
            from tcv.runner import _ferma_tutto
            _ferma_tutto(self._motore)
            self._motore = None

    @property
    def ha_motore(self) -> bool:
        return self._motore is not None

    def __call__(self, *args: str, dati: bool = True) -> tuple[int, str, str]:
        dati = dati and not self.ha_motore  # con un motore la cartella e' la sua (2.20, regola 88)
        argv = [*self.base, *args, *(["--data", str(self.dati)] if dati else [])]
        res = run(argv, cwd=self.root, timeout=self.timeout, env=self.env)
        return res.returncode, res.stdout, res.stderr


def _ultima(testo: str) -> str:
    righe = [r for r in testo.strip().splitlines() if r.strip()]
    return righe[-1] if righe else ""


class Controlli:
    """Conta i controlli fatti e raccoglie quelli che non passano."""

    def __init__(self, t: Terminale):
        self.t, self.fatti = t, 0
        self.problemi: list[Finding] = []
        self.versione: int | None = None
        self.aree_stato: list[str] | None = None  # le aree contate da status --json (regola 146)

    def ok(self, cond, rule: str, msg: str, sev: Severity = Severity.LOW) -> bool:
        self.fatti += 1
        if not cond:
            self.problemi.append(_f(rule, msg, self.t.lanciatore.name, sev))
        return bool(cond)


def controlla_terminale(t: Terminale) -> tuple[list[Finding], int]:
    """Restituisce i problemi e il numero di controlli fatti."""
    k = Controlli(t)
    c, o, e = t("commands", dati=False)
    righe = o.strip().splitlines()
    if not k.ok(c == 0 and righe, "guida-commands", M_("2.10: «{nome} commands» non risponde (uscita {codice}): "
                                                       "{errore}", nome=t.nome, codice=c, errore=_ultima(e)[:160]),
                Severity.HIGH):
        return k.problemi, k.fatti
    # v8: «Not commands…»; v7 in italiano: «Non sono comandi…»; altrimenti una v7 in un'altra lingua
    versione = 8 if righe[-1].startswith(TESTI[8]["non_comandi"]) else (
        7 if righe[-1].startswith("Non sono comandi") else None)
    k.versione = versione
    cattive = [r for r in righe[:-1] if not RIGA_COMANDO.match(r)]
    k.ok(not cattive, "guida-commands", M_("2.10: righe di commands non nella forma «<!>id  <sommario>»: {righe}",
                                           righe=cattive[:2]))
    lista = _commands_json(t, k, righe, versione)
    if lista is None:
        return k.problemi, k.fatti
    acceso = _stato(t, k, versione)
    if versione == 8 and k.aree_stato is not None:
        _letture_v8(k, {str(x.get("id")) for x in lista})
    if versione:
        _testi_esatti(t, k, lista, righe, acceso, versione)
    else:
        c, o, e = t("exec", "cosa.inventata")
        k.ok(c == 1 and _ultima(e).startswith("cosa.inventata: "), "guida-errori",
             M_("2.9 E1: un comando sconosciuto deve dare uscita 1 e un messaggio che comincia col comando"))
    return k.problemi, k.fatti


def _commands_json(t: Terminale, k: Controlli, righe: list[str], versione: int | None) -> list[dict] | None:
    c, o, e = t("commands", "--json", dati=False)
    try:
        lista = json.loads(o)
    except ValueError:
        lista = None
    if not k.ok(isinstance(lista, list) and lista, "guida-json", M_("2.10: commands --json non da' una lista JSON")):
        return None
    k.ok("\n" not in o.strip(), "guida-json", M_("2.24.74: le uscite --json devono stare su una riga"))
    ids = [str(x.get("id")) for x in lista]
    k.ok(all(ID.match(i) for i in ids), "guida-nomi",
         M_("2.2: nomi non nella forma area.azione: {nomi}", nomi=[i for i in ids if not ID.match(i)][:3]))
    if versione:
        _commands_json_della_versione(k, lista, righe, ids, versione)
    return lista


def _commands_json_della_versione(k: Controlli, lista: list[dict], righe: list[str], ids: list[str],
                                  versione: int) -> None:
    """Coi nomi della versione: le chiavi di ogni comando, gli esempi, i comandi irreversibili, le letture."""
    v = TESTI[versione]
    chiavi = v["chiavi"]
    senza = [x.get("id") for x in lista if not chiavi <= set(x)]
    k.ok(not senza, "guida-json", M_("2.10: in commands --json mancano chiavi ({chiavi}) in: {comandi}",
                                     chiavi=", ".join(sorted(chiavi)), comandi=senza[:3]))
    _esempi_completi(k, lista, v)
    irreversibili = {x["id"] for x in lista if x.get(v["irreversible"])}
    k.ok(irreversibili == {r[1:].split("  ")[0] for r in righe if r.startswith("!")}, "guida-commands",
         M_("2.7: i comandi con ! in commands devono essere quelli irreversibili"))
    aree = {i.split(".")[0] for i in ids}
    imp, leggi_ = v["settings"], v["read"]
    if imp in aree:
        k.ok(f"{imp}.{leggi_}" in ids, "guida-letture", M_("2.2: manca {comando}", comando=f"{imp}.{leggi_}"))
    # v8, regola 146: le aree con id sono quelle che status conta (si controllano dopo, in _letture_v8);
    # le altre aree possono essere cose sole con il solo .read. Nella v7 si deduce dai parametri di .leggi.
    if versione == 7:
        _elenchi_v7(k, lista, ids, sorted(aree - {imp}), v)


def _esempi_completi(k: Controlli, lista: list[dict], v: dict) -> None:
    """2.3: l'esempio di un comando ha tutti i suoi parametri obbligatori."""
    P, E, O = v["params"], v["example"], v["required"]
    monchi = [x["id"] for x in lista if isinstance(x.get(P), dict) and isinstance(x.get(E), dict)
              and any(isinstance(s, dict) and s.get(O) and n not in x[E] for n, s in x[P].items())]
    k.ok(not monchi, "guida-esempi", M_("2.3: esempi senza tutti i parametri obbligatori: {comandi}",
                                        comandi=monchi[:3]))


def _elenchi_v7(k: Controlli, lista: list[dict], ids: list[str], aree: list[str], v: dict) -> None:
    """v7: un'area che si legge indicando quale cosa deve avere anche il suo elenco."""
    P, O, elenco, leggi_ = v["params"], v["required"], v["list"], v["read"]
    per_id = {str(x.get("id")): x for x in lista}
    for area in aree:
        leggi = per_id.get(f"{area}.{leggi_}")
        parametri = leggi.get(P) if leggi else None
        # un'area con id si legge indicando quale cosa; senza parametri obbligatori e' una cosa sola,
        # come le impostazioni, e non ha un elenco
        rif = [s.get(v["type"]) for s in (parametri or {}).values() if isinstance(s, dict) and s.get(O)]
        # ...e se il riferimento e' a un'altra area (calcoli.leggi lavoro=<n>), l'elenco e' quello dell'altra
        propria = [x for x in rif if x in TIPI or _stessa_area(str(x), area)]
        if propria:
            k.ok(f"{area}.{elenco}" in ids, "guida-letture",
                 M_("2.2: c'e' {lettura} ma manca {elenco}", lettura=f"{area}.{leggi_}", elenco=f"{area}.{elenco}"))


def _letture_v8(k: Controlli, ids: set[str]) -> None:
    """Regola 146 della v8: ogni area contata da status ha <area>.list e <area>.read."""
    for area in k.aree_stato or []:
        manca = [f"{area}.{a}" for a in ("list", "read") if f"{area}.{a}" not in ids]
        k.ok(not manca, "guida-letture", M_("2.2/146: status conta l'area {area}, che deve avere list e read: manca "
                                            "{comandi}", area=area, comandi=", ".join(manca)))


def _stessa_area(tipo: str, area: str) -> bool:
    """Il tipo di riferimento indica questa area? («riga» per righe, «nota» per note, «lavoro» non per calcoli)"""
    n = len(os.path.commonprefix([tipo.lower(), area.lower()]))
    return n >= min(3, len(tipo), len(area))


def _stato(t: Terminale, k: Controlli, versione: int | None) -> bool:
    """Controlla status/stato, events/eventi e inspect. Restituisce False se il motore e' spento (2.20)."""
    v = TESTI[versione or 7]
    st, ev = v["status"], v["events"]
    c, o, e = t(st)
    if c != 0 and not motore_spento(t.nome, c, e):
        c2, o2, e2 = t(st, dati=False)  # un motore acceso puo' rifiutare --data (2.20)
        if motore_spento(t.nome, c2, e2):
            c, o, e = c2, o2, e2
    if motore_spento(t.nome, c, e):
        k.problemi.append(_f("guida-motore", M_("2.20: {verbo}, {verbo} --json e inspect non controllati: il "
                                                "programma ha un motore e risponde che e' spento; da ricontrollare con "
                                                "il motore acceso", verbo=st), t.lanciatore.name, Severity.INFO))
        c, o, e = t(ev)
        k.ok(c == 0 and o.strip() == "", "guida-eventi", M_("2.24.19: {verbo} su dati vuoti: nessuna riga, uscita 0",
                                                            verbo=ev))
        return False
    rs = o.strip().splitlines()
    k.ok(c == 0 and 0 < len(rs) <= 10 and rs[0].startswith(f"{t.nome} "), "guida-stato",
         M_("2.12: {verbo} deve dare al massimo 10 righe, la prima «{nome} <versione>»", verbo=st, nome=t.nome),
         Severity.MEDIUM)
    if versione:
        k.ok(bool(rs) and re.fullmatch(v["ultimo"], rs[-1]), "guida-stato",
             M_("2.12: l'ultima riga di {verbo} deve essere «{riga}»", verbo=st, riga=v["ultimo_testo"]))
        c, o, e = t(st, "--json")
        try:
            chiavi = list(json.loads(o))
        except (ValueError, TypeError):
            chiavi = []
        k.ok(chiavi == v["stato_json"], "guida-json", M_("2.24.18: {verbo} --json deve avere le chiavi {chiavi}",
                                                         verbo=st, chiavi=", ".join(v["stato_json"])))
        try:
            aree = json.loads(o).get("areas" if versione == 8 else "aree")
        except (ValueError, TypeError, AttributeError):
            aree = None
        k.aree_stato = list(aree) if isinstance(aree, dict) else None
    c, o, e = t(ev)
    k.ok(c == 0 and o.strip() == "", "guida-eventi", M_("2.24.19: {verbo} su dati vuoti: nessuna riga, uscita 0",
                                                        verbo=ev))
    c, o, e = t("inspect")
    try:
        radice = json.loads(o)
    except ValueError:
        radice = None
    k.ok(c == 0 and isinstance(radice, dict), "guida-inspect",
         M_("2.16: inspect senza percorso deve dare tutto lo stato"))
    return True


def _testi_esatti(t: Terminale, k: Controlli, lista: list[dict], righe: list[str], acceso: bool,
                  versione: int) -> None:
    v = TESTI[versione]
    k.ok(righe[-1].startswith(v["non_comandi"]), "guida-commands",
         M_("2.10: l'ultima riga di commands deve essere «{inizio}…»", inizio=v["non_comandi"]))
    male = []
    for x in lista[:60]:
        c, o, e = t("describe", x["id"], dati=False)
        rr = o.splitlines()
        if (c != 0 or not rr or rr[0] != f"{x['id']}: {x.get(v['summary'])}"
                or not rr[-1].startswith(f"{v['esempio']}{t.nome} exec {x['id']}")
                or (v["annulla"] in rr) != bool(x.get(v["irreversible"]))
                or any(r != r.rstrip() for r in rr)):
            male.append(x["id"])
    k.ok(not male, "guida-describe", M_("2.10/2.24.5: describe non nella forma attesa per: {comandi}",
                                        comandi=male[:3]))
    c, o, e = t("exec", "cosa.inventata")
    k.ok(c == 1 and _ultima(e) == v["e1"], "guida-errori",
         M_("2.9 E1: atteso «{atteso}», dato {dato!r}", atteso=v["e1"], dato=_ultima(e)[:120]))
    c, o, e = t("verbo_inventato")
    k.ok(c == 1 and e8_ok(t.nome, _ultima(e), versione), "guida-errori",
         M_("2.9 E8: atteso «{nome}: <cosa non va>; {uso}» (dopo, solo altri verbi come «| py <file|->»), dato "
            "{dato!r}", nome=t.nome, uso=uso(t.nome, versione), dato=_ultima(e)[:160]))
    c, o, e = t("--json", "verbo_inventato")
    try:
        err = json.loads(_ultima(e))
    except ValueError:
        err = {}
    chiavi_err = v["errore_json"]
    k.ok(c == 1 and isinstance(err, dict) and set(err) == chiavi_err and err.get("ok") is False, "guida-json",
         M_("2.9: con --json l'errore va su stderr come {{{chiavi}}}", chiavi=", ".join(sorted(chiavi_err))))
    if acceso:
        c, o, e = t("inspect", "cosa_che_non_c_e")
        k.ok(c == 1 and _ultima(e).startswith(v["e9"]), "guida-errori",
             M_("2.9 E9: inspect di un percorso sbagliato"))
    c, o, e = t(v["status"], v["after"], "1")
    k.ok(c == 1 and v["non_vale"] in _ultima(e), "guida-errori",
         M_("2.24.3: un'opzione al posto sbagliato e' E8 «<opzione>{non_vale}<verbo>»", non_vale=v["non_vale"]))
    _parametri(t, k, lista, versione)


def _parametri(t: Terminale, k: Controlli, lista: list[dict], versione: int = 7) -> None:
    """E2 ed E3 su un'azione che ha un parametro obbligatorio (con --dry-run: niente scritto)."""
    v = TESTI[versione]
    P, O, T = v["params"], v["required"], v["type"]
    for x in lista:
        if x.get(v["read_key"]) or not isinstance(x.get(P), dict):
            continue
        if not any(isinstance(s, dict) and s.get(O) and s.get(T) in TIPI for s in x[P].values()):
            continue
        cid = x["id"]
        dati = True
        c, o, e = t("exec", cid, "--dry-run")
        if c == 1 and e8_ok(t.nome, _ultima(e)) and ("--data" + v["non_vale"]).rstrip() in _ultima(e):
            dati = False  # 2.20: il motore usa la sua cartella; con --dry-run non si scrive niente
            c, o, e = t("exec", cid, "--dry-run", dati=False)
        k.ok(c == 1 and re.fullmatch(re.escape(cid) + v["e3"], _ultima(e)), "guida-errori",
             M_("2.9 E3: {comando} senza parametri obbligatori, dato {dato!r}", comando=cid, dato=_ultima(e)[:120]))
        c, o, e = t("exec", cid, "parametro_inventato=1", "--dry-run", dati=dati)
        k.ok(c == 1 and _ultima(e).startswith(cid + v["e2"]),
             "guida-errori", M_("2.9 E2: {comando} con un parametro sconosciuto, dato {dato!r}", comando=cid,
                                dato=_ultima(e)[:120]))
        return


# ---------------------------------------------------- controllo ufficiale
def ufficiale_di_the_command(root: Path, nome: str, timeout: int) -> tuple[list[Finding], str] | None:
    """Il controllo da fuori di THE COMMAND (`conformance/check.py`), se il progetto ha `conformance.json` e la
    variabile TCV_COMMAND_CHECK dice dov'e'. Ogni riga «NO …» diventa un problema. None = non c'e'."""
    check = os.environ.get("TCV_COMMAND_CHECK")
    if not check or not Path(check).is_file() or not (root / "conformance.json").is_file():
        return None
    res = run([sys.executable, check, str(root)], cwd=root, timeout=timeout,
              env={f"{nome.upper()}_PYTHON": sys.executable})
    righe = (res.stdout or "").splitlines()
    out = []
    for r in righe:
        if r.startswith("NO "):
            testo, _, perche = r[3:].strip().partition("  <- ")
            out.append(_f("guida-v8", f"{testo}" + (f": {perche[:200]}" if perche else ""), "conformance.json"))
    sintesi = next((r.strip() for r in reversed(righe) if re.fullmatch(r"\s*\d+/\d+ OK\s*", r)), None)
    if sintesi is None:
        return [_f("guida-v8", M_("il controllo di THE COMMAND non ha finito (uscita {codice}): {errore}",
                                  codice=res.returncode, errore=_ultima(res.stderr)[:200]), "conformance.json",
                   Severity.MEDIUM)], "non finito"
    return out, sintesi


# ------------------------------------------------------------------ tool
class Guida(Tool):
    name = "guida"
    solo_progetto_intero = True
    description = (N_("Interno: il programma rispetta il sistema dei comandi (AGENTS.md, lanciatori, commands, "
                   "describe, status, errori)?"))
    builtin = True
    runs_project_code = True  # lancia il comando da terminale del programma

    def applicable(self, ctx: ProjectContext):
        agents = ctx.root / "AGENTS.md"
        dichiarato = agents.is_file() and "commands" in agents.read_text(encoding="utf-8", errors="replace")
        if not (dichiarato or lanciatori(ctx.root)):
            return False, tr("il progetto non usa il sistema dei comandi (niente AGENTS.md ne' lanciatori)")
        return True, ""

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        nomi = lanciatori(ctx.root)
        nome = nomi[0] if nomi else None
        out = controlla_file(ctx.root, nome or "programma")
        if not nome:
            out.append(_f("guida-lanciatori", M_("2.16: nessun lanciatore <nome>.cmd / <nome>.sh nella radice"), None,
                          Severity.MEDIUM))
            return out, tr("solo i file: nessun lanciatore da provare")
        out += controlla_lanciatori(ctx.root, nome, ctx)
        ufficiale = ufficiale_di_the_command(ctx.root, nome, min(cfg.timeout, 900))
        if ufficiale is not None:
            trovati, sintesi = ufficiale
            return out + trovati, tr("programma «{nome}»: controllo ufficiale di THE COMMAND, {sintesi}", nome=nome,
                                     sintesi=sintesi)
        t_dir = tempfile.mkdtemp(prefix="tcv-guida-")
        try:
            dati = Path(t_dir) / "dati"
            dati.mkdir()
            t = Terminale(ctx.root, nome, dati, min(cfg.timeout, 120))
            if not t.lanciatore.is_file():
                return out, tr("solo i file: manca {lanciatore}", lanciatore=t.lanciatore.name)
            motore = ""
            if t.motore_cfg:
                perche = t.avvia_motore()
                motore = tr("; motore di prova acceso") if perche is None else tr("; motore: {perche}", perche=perche)
            try:
                trovati, fatti = controlla_terminale(t)
            except subprocess.SubprocessError as exc:
                trovati, fatti = [_f("guida-commands", M_("il lanciatore non parte: {errore}", errore=exc),
                                     t.lanciatore.name, Severity.HIGH)], 0
            finally:
                t.ferma_motore()
        finally:
            shutil.rmtree(t_dir, ignore_errors=True)
        out += trovati
        return out, tr("programma «{nome}»: {fatti} controlli sul terminale, su dati provvisori{motore}",
                       nome=nome, fatti=fatti, motore=motore)
