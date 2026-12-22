"""Strumento interno `guida`: il programma rispetta il sistema dei comandi?

Controlla, da fuori, un programma fatto seguendo la GUIDA del sistema dei
comandi (versione 7): la pagina per l'AI, i lanciatori, e poi il comando da
terminale vero, lanciato su una cartella di dati vuota e provvisoria:
`commands`, `describe` di ogni comando, `stato`, `eventi`, `inspect`, i
messaggi d'errore e l'uscita `--json`. Non conosce i comandi del programma:
prova solo cio' che vale per tutti.

I messaggi e i titoli seguono la lingua del programma (2.1): i testi esatti si
controllano nei programmi in italiano; negli altri solo i formati che non
dipendono dalla lingua.

Programmi con un motore sempre acceso (2.20): se `stato` risponde che il
motore e' spento, `stato`, `stato --json` e `inspect` non si possono provare e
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

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.runner import run, which
from tcv.tools.base import Tool

ID = re.compile(r"^[a-z]+\.[a-z_]+$")
RIGA_COMANDO = re.compile(r"^!?[a-z]+\.[a-z_]+  \S")
TIPI = {"string", "integer", "number", "boolean", "object", "list"}
CHIAVI_COMANDO = {"id", "sommario", "parametri", "esempio", "lettura", "irreversibile", "note", "campi"}
CHIAVI_STATO = ["programma", "versione", "aree", "impostazioni", "saltati", "motore", "ultimo_evento"]
PARTI = [  # 2.18, nell'ordine
    ("da dove si comincia", r"da dove si comincia|dove si comincia|come si comincia"),
    ("i sette verbi", r"verbi"),
    ("i comandi che fanno il grosso del lavoro", r"comandi"),
    ("uno script run", r"script|\brun\b"),
    ("cosa sapere", r"cosa sapere"),
    ("dove sta lo stato", r"dove sta lo stato|stato su disco|dove stanno i dati"),
    ("scelte di questo programma", r"scelte di questo programma"),
]
ITALIANO = re.compile(r"cosa sapere|da dove si comincia|scelte di questo programma")


def uso(nome: str) -> str:
    return (f"uso: {nome} commands | describe <comando> | [exec] <comando> nome=valore … | run <file|-> | "
            f"inspect <percorso> | stato | eventi")


# dopo i sette verbi il programma puo' elencare i suoi (2.21: «py <file|->»)
_ALTRI_VERBI = re.compile(r"(?: \| [a-z]+(?: <[^>]*>)?)*")


def e8_ok(nome: str, riga: str) -> bool:
    """La riga e' un E8 (2.9): «<nome>: <cosa non va>; uso: …», con eventuali verbi in piu' in fondo."""
    if not riga.startswith(f"{nome}: ") or f"; {uso(nome)}" not in riga:
        return False
    return bool(_ALTRI_VERBI.fullmatch(riga.split(f"; {uso(nome)}", 1)[1]))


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
        return [_f("guida-agents", "2.18: manca AGENTS.md nella radice, la pagina da cui un'AI comincia", None,
                   Severity.MEDIUM)]
    testo = agents.read_text(encoding="utf-8", errors="replace")
    titoli = [t.lower() for t in re.findall(r"^#{2,3}\s+(.+)$", testo, re.M)]
    italiano = any(ITALIANO.search(t) for t in titoli)
    out: list[Finding] = []
    if italiano:
        out += _parti(titoli)
        if not re.search(rf"\b{re.escape(nome.upper())}_DATA\b", testo) or "--data" not in testo:
            out.append(_f("guida-agents", f"2.18: AGENTS.md deve dire dove sta lo stato, con --data e "
                          f"{nome.upper()}_DATA", "AGENTS.md"))
    if not all(v in testo for v in ("stato", "commands", "describe")):
        out.append(_f("guida-agents", "2.18: AGENTS.md deve dire di cominciare da stato, poi commands, poi describe",
                      "AGENTS.md"))
    for altro in ("CLAUDE.md", "README.md"):
        p = root / altro
        if not p.is_file() or "AGENTS.md" not in p.read_text(encoding="utf-8", errors="replace"):
            out.append(_f("guida-rimandi", f"2.18: {altro} deve avere una riga che rimanda ad AGENTS.md",
                          altro if p.is_file() else None))
    return out


def _parti(titoli: list[str]) -> list[Finding]:
    out, pos = [], -1
    for nome_parte, schema in PARTI:
        trovati = [i for i, t in enumerate(titoli) if re.search(schema, t)]
        dopo = [i for i in trovati if i > pos]
        if not trovati:
            out.append(_f("guida-agents", f"2.18: AGENTS.md non ha la parte «{nome_parte}»", "AGENTS.md"))
        elif not dopo:
            out.append(_f("guida-agents", f"2.18: in AGENTS.md la parte «{nome_parte}» e' fuori ordine", "AGENTS.md"))
        else:
            pos = dopo[0]
    return out


def controlla_lanciatori(root: Path, nome: str, ctx: ProjectContext) -> list[Finding]:
    out: list[Finding] = []
    cmd, sh = root / f"{nome}.cmd", root / f"{nome}.sh"
    for p in (cmd, sh):
        if not p.is_file():
            out.append(_f("guida-lanciatori", f"2.16: manca il lanciatore {p.name}", None, Severity.MEDIUM))
    if cmd.is_file():
        t = cmd.read_text(encoding="utf-8", errors="replace")
        python = "python" in t.lower()
        if "%*" not in t or (python and f"{nome.upper()}_PYTHON" not in t.upper()):
            out.append(_f("guida-lanciatori", f"2.16: {cmd.name} deve passare %*"
                          + (f" e accettare {nome.upper()}_PYTHON" if python else ""), cmd.name))
    if sh.is_file():
        raw = sh.read_bytes()
        if not raw.startswith(b"#!/bin/sh") or b"\r" in raw or b'"$@"' not in raw:
            out.append(_f("guida-lanciatori", f"2.16: {sh.name} deve cominciare con #!/bin/sh, avere a capo LF e "
                          "passare \"$@\"", sh.name))
    attr = root / ".gitattributes"
    righe = attr.read_text(encoding="utf-8", errors="replace") if attr.is_file() else ""
    if "*.cmd text eol=crlf" not in righe or "*.sh text eol=lf" not in righe:
        out.append(_f("guida-lanciatori", "2.16: .gitattributes deve avere «*.cmd text eol=crlf» e «*.sh text eol=lf»",
                      ".gitattributes" if attr.is_file() else None))
    git = which("git")
    if sh.is_file() and ctx.is_git_repo and git:
        res = run([git, "ls-files", "-s", sh.name], cwd=root, timeout=60)
        if res.returncode == 0 and res.stdout and not res.stdout.startswith("100755"):
            out.append(_f("guida-lanciatori", f"2.16: {sh.name} non e' eseguibile in git: git update-index --chmod=+x "
                          f"{sh.name}", sh.name))
    return out


# -------------------------------------------------------------- dinamico
class Terminale:
    """Il comando da terminale del programma, lanciato come processo vero su dati provvisori."""

    def __init__(self, root: Path, nome: str, dati: Path, timeout: int):
        self.root, self.nome, self.dati, self.timeout = root, nome, dati, timeout
        self.windows = sys.platform.startswith("win")
        self.lanciatore = root / (f"{nome}.cmd" if self.windows else f"{nome}.sh")
        self.base = ["cmd", "/c", str(self.lanciatore)] if self.windows else [shutil.which("sh") or "/bin/sh",
                                                                               str(self.lanciatore)]
        self.env = {f"{nome.upper()}_PYTHON": sys.executable, f"{nome.upper()}_DATA": str(dati)}

    def __call__(self, *args: str, dati: bool = True) -> tuple[int, str, str]:
        argv = [*self.base, *args, *(["--data", str(self.dati)] if dati else [])]
        res = run(argv, cwd=self.root, timeout=self.timeout, env=self.env)
        return res.returncode, res.stdout, res.stderr


def _ultima(testo: str) -> str:
    righe = [r for r in testo.strip().splitlines() if r.strip()]
    return righe[-1] if righe else ""


class Controlli:
    """Conta i controlli fatti e raccoglie quelli che non passano."""

    def __init__(self, t: Terminale):
        self.t, self.fatti, self.problemi = t, 0, []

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
    if not k.ok(c == 0 and righe, "guida-commands", f"2.10: «{t.nome} commands» non risponde (uscita {c}): "
                f"{_ultima(e)[:160]}", Severity.HIGH):
        return k.problemi, k.fatti
    it = righe[-1].startswith("Non sono comandi")  # i messaggi seguono la lingua del programma (2.1)
    cattive = [r for r in righe[:-1] if not RIGA_COMANDO.match(r)]
    k.ok(not cattive, "guida-commands", f"2.10: righe di commands non nella forma «<!>id  <sommario>»: {cattive[:2]}")
    lista = _commands_json(t, k, righe, it)
    if lista is None:
        return k.problemi, k.fatti
    acceso = _stato(t, k, it)
    if it:
        _testi_italiani(t, k, lista, righe, acceso)
    else:
        c, o, e = t("exec", "cosa.inventata")
        k.ok(c == 1 and _ultima(e).startswith("cosa.inventata: "), "guida-errori",
             "2.9 E1: un comando sconosciuto deve dare uscita 1 e un messaggio che comincia col comando")
    return k.problemi, k.fatti


def _commands_json(t: Terminale, k: Controlli, righe: list[str], it: bool) -> list[dict] | None:
    c, o, e = t("commands", "--json", dati=False)
    try:
        lista = json.loads(o)
    except ValueError:
        lista = None
    if not k.ok(isinstance(lista, list) and lista, "guida-json", "2.10: commands --json non da' una lista JSON"):
        return None
    k.ok("\n" not in o.strip(), "guida-json", "2.24.74: le uscite --json devono stare su una riga")
    ids = [str(x.get("id")) for x in lista]
    k.ok(all(ID.match(i) for i in ids), "guida-nomi",
         f"2.2: nomi non nella forma area.azione: {[i for i in ids if not ID.match(i)][:3]}")
    if it:
        senza = [x.get("id") for x in lista if not CHIAVI_COMANDO <= set(x)]
        k.ok(not senza, "guida-json", f"2.10: in commands --json mancano chiavi ({', '.join(sorted(CHIAVI_COMANDO))}) "
             f"in: {senza[:3]}")
        monchi = [x["id"] for x in lista if isinstance(x.get("parametri"), dict) and isinstance(x.get("esempio"), dict)
                  and any(isinstance(s, dict) and s.get("obbligatorio") and n not in x["esempio"]
                          for n, s in x["parametri"].items())]
        k.ok(not monchi, "guida-esempi", f"2.3: esempi senza tutti i parametri obbligatori: {monchi[:3]}")
        irreversibili = {x["id"] for x in lista if x.get("irreversibile")}
        k.ok(irreversibili == {r[1:].split("  ")[0] for r in righe if r.startswith("!")}, "guida-commands",
             "2.7: i comandi con ! in commands devono essere quelli irreversibili")
        aree = {i.split(".")[0] for i in ids}
        if "impostazioni" in aree:
            k.ok("impostazioni.leggi" in ids, "guida-letture", "2.2: manca impostazioni.leggi")
        per_id = {str(x.get("id")): x for x in lista}
        for area in sorted(aree - {"impostazioni"}):
            leggi = per_id.get(f"{area}.leggi")
            parametri = leggi.get("parametri") if leggi else None
            # un'area con id si legge indicando quale cosa; senza parametri obbligatori e' una cosa sola,
            # come le impostazioni, e non ha un elenco
            rif = [s.get("tipo") for s in (parametri or {}).values() if isinstance(s, dict) and s.get("obbligatorio")]
            # ...e se il riferimento e' a un'altra area (calcoli.leggi lavoro=<n>), l'elenco e' quello dell'altra
            propria = [x for x in rif if x in TIPI or _stessa_area(str(x), area)]
            if propria:
                k.ok(f"{area}.elenco" in ids, "guida-letture", f"2.2: c'e' {area}.leggi ma manca {area}.elenco")
    return lista


def _stessa_area(tipo: str, area: str) -> bool:
    """Il tipo di riferimento indica questa area? («riga» per righe, «nota» per note, «lavoro» non per calcoli)"""
    n = len(os.path.commonprefix([tipo.lower(), area.lower()]))
    return n >= min(3, len(tipo), len(area))


def _stato(t: Terminale, k: Controlli, it: bool) -> bool:
    """Controlla stato, eventi e inspect. Restituisce False se il motore e' spento (2.20)."""
    c, o, e = t("stato")
    if c != 0 and not motore_spento(t.nome, c, e):
        c2, o2, e2 = t("stato", dati=False)  # un motore acceso puo' rifiutare --data (2.20)
        if motore_spento(t.nome, c2, e2):
            c, o, e = c2, o2, e2
    if motore_spento(t.nome, c, e):
        k.problemi.append(_f("guida-motore", "2.20: stato, stato --json e inspect non controllati: il programma ha "
                             "un motore e risponde che e' spento; da ricontrollare con il motore acceso",
                             t.lanciatore.name, Severity.INFO))
        c, o, e = t("eventi")
        k.ok(c == 0 and o.strip() == "", "guida-eventi", "2.24.19: eventi su dati vuoti: nessuna riga, uscita 0")
        return False
    rs = o.strip().splitlines()
    k.ok(c == 0 and 0 < len(rs) <= 10 and rs[0].startswith(f"{t.nome} "), "guida-stato",
         f"2.12: stato deve dare al massimo 10 righe, la prima «{t.nome} <versione>»", Severity.MEDIUM)
    if it:
        k.ok(bool(rs) and re.fullmatch(r"ultimo evento: \d+", rs[-1]), "guida-stato",
             "2.12: l'ultima riga di stato deve essere «ultimo evento: <n>»")
        c, o, e = t("stato", "--json")
        try:
            chiavi = list(json.loads(o))
        except (ValueError, TypeError):
            chiavi = []
        k.ok(chiavi == CHIAVI_STATO, "guida-json", f"2.24.18: stato --json deve avere le chiavi "
             f"{', '.join(CHIAVI_STATO)}")
    c, o, e = t("eventi")
    k.ok(c == 0 and o.strip() == "", "guida-eventi", "2.24.19: eventi su dati vuoti: nessuna riga, uscita 0")
    c, o, e = t("inspect")
    try:
        radice = json.loads(o)
    except ValueError:
        radice = None
    k.ok(c == 0 and isinstance(radice, dict), "guida-inspect", "2.16: inspect senza percorso deve dare tutto lo stato")
    return True


def _testi_italiani(t: Terminale, k: Controlli, lista: list[dict], righe: list[str], acceso: bool = True) -> None:
    k.ok(righe[-1].startswith("Non sono comandi (serve una persona): "), "guida-commands",
         "2.10: l'ultima riga di commands deve essere «Non sono comandi (serve una persona): …»")
    male = []
    for x in lista[:60]:
        c, o, e = t("describe", x["id"], dati=False)
        rr = o.splitlines()
        if (c != 0 or not rr or rr[0] != f"{x['id']}: {x.get('sommario')}"
                or not rr[-1].startswith(f"esempio: {t.nome} exec {x['id']}")
                or ("non si può annullare" in rr) != bool(x.get("irreversibile"))
                or any(r != r.rstrip() for r in rr)):
            male.append(x["id"])
    k.ok(not male, "guida-describe", f"2.10/2.24.5: describe non nella forma attesa per: {male[:3]}")
    c, o, e = t("exec", "cosa.inventata")
    k.ok(c == 1 and _ultima(e) == "cosa.inventata: comando sconosciuto; vedi «commands»", "guida-errori",
         f"2.9 E1: atteso «cosa.inventata: comando sconosciuto; vedi «commands»», dato {_ultima(e)[:120]!r}")
    c, o, e = t("verbo_inventato")
    k.ok(c == 1 and e8_ok(t.nome, _ultima(e)), "guida-errori",
         f"2.9 E8: atteso «{t.nome}: <cosa non va>; {uso(t.nome)}» (dopo, solo altri verbi come «| py <file|->»), "
         f"dato {_ultima(e)[:160]!r}")
    c, o, e = t("--json", "verbo_inventato")
    try:
        err = json.loads(_ultima(e))
    except ValueError:
        err = {}
    k.ok(c == 1 and isinstance(err, dict) and set(err) == {"ok", "errore", "riga", "parametro"}
         and err.get("ok") is False, "guida-json", "2.9: con --json l'errore va su stderr come "
         "{ok, errore, riga, parametro}")
    if acceso:
        c, o, e = t("inspect", "cosa_che_non_c_e")
        k.ok(c == 1 and _ultima(e).startswith("inspect: cosa_che_non_c_e: niente «cosa_che_non_c_e» qui; c'è: "),
             "guida-errori", "2.9 E9: inspect di un percorso sbagliato")
    c, o, e = t("stato", "--dopo", "1")
    k.ok(c == 1 and " non vale per " in _ultima(e), "guida-errori",
         "2.24.3: un'opzione al posto sbagliato e' E8 «<opzione> non vale per <verbo>»")
    _parametri(t, k, lista)


def _parametri(t: Terminale, k: Controlli, lista: list[dict]) -> None:
    """E2 ed E3 su un'azione che ha un parametro obbligatorio (con --dry-run: niente scritto)."""
    for x in lista:
        if x.get("lettura") or not isinstance(x.get("parametri"), dict):
            continue
        if not any(isinstance(s, dict) and s.get("obbligatorio") and s.get("tipo") in TIPI
                   for s in x["parametri"].values()):
            continue
        cid = x["id"]
        dati = True
        c, o, e = t("exec", cid, "--dry-run")
        if c == 1 and e8_ok(t.nome, _ultima(e)) and "--data non vale" in _ultima(e):
            dati = False  # 2.20: il motore usa la sua cartella; con --dry-run non si scrive niente
            c, o, e = t("exec", cid, "--dry-run", dati=False)
        k.ok(c == 1 and re.fullmatch(rf"{re.escape(cid)}: \S+: dato niente, va bene: .+", _ultima(e)), "guida-errori",
             f"2.9 E3: {cid} senza parametri obbligatori, dato {_ultima(e)[:120]!r}")
        c, o, e = t("exec", cid, "parametro_inventato=1", "--dry-run", dati=dati)
        k.ok(c == 1 and _ultima(e).startswith(f"{cid}: parametro_inventato: parametro sconosciuto; va bene: "),
             "guida-errori", f"2.9 E2: {cid} con un parametro sconosciuto, dato {_ultima(e)[:120]!r}")
        return


# ------------------------------------------------------------------ tool
class Guida(Tool):
    name = "guida"
    description = ("Interno: il programma rispetta il sistema dei comandi (AGENTS.md, lanciatori, commands, "
                   "describe, stato, errori)?")
    builtin = True
    runs_project_code = True  # lancia il comando da terminale del programma

    def applicable(self, ctx: ProjectContext):
        agents = ctx.root / "AGENTS.md"
        dichiarato = agents.is_file() and "commands" in agents.read_text(encoding="utf-8", errors="replace")
        if not (dichiarato or lanciatori(ctx.root)):
            return False, "il progetto non usa il sistema dei comandi (niente AGENTS.md ne' lanciatori)"
        return True, ""

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        nomi = lanciatori(ctx.root)
        nome = nomi[0] if nomi else None
        out = controlla_file(ctx.root, nome or "programma")
        if not nome:
            out.append(_f("guida-lanciatori", "2.16: nessun lanciatore <nome>.cmd / <nome>.sh nella radice", None,
                          Severity.MEDIUM))
            return out, "solo i file: nessun lanciatore da provare"
        out += controlla_lanciatori(ctx.root, nome, ctx)
        t_dir = tempfile.mkdtemp(prefix="tcv-guida-")
        try:
            dati = Path(t_dir) / "dati"
            dati.mkdir()
            t = Terminale(ctx.root, nome, dati, min(cfg.timeout, 120))
            if not t.lanciatore.is_file():
                return out, f"solo i file: manca {t.lanciatore.name}"
            try:
                trovati, fatti = controlla_terminale(t)
            except subprocess.SubprocessError as exc:
                trovati, fatti = [_f("guida-commands", f"il lanciatore non parte: {exc}", t.lanciatore.name,
                                     Severity.HIGH)], 0
        finally:
            shutil.rmtree(t_dir, ignore_errors=True)
        out += trovati
        return out, f"programma «{nome}»: {fatti} controlli sul terminale, su dati provvisori"
