"""Optional per-project configuration, read from `.tcv.toml` in the scanned folder.

Precedence: defaults < `.tcv.toml` < environment variables (`TCV_*`) < command line.

Example:

    [scan]
    exclude = ["vendor/", "legacy/"]
    disable = ["ruff"]

    [semgrep]
    config = ["p/python", "rules/our-rules.yml"]
    bundled_rules = true   # also run the rules shipped with THE CODE VERIFIER

    [gate]
    fail_on = "high"     # severity that makes `tcv scan` exit with code 1
    only_new = true      # with --baseline, consider only findings not in the baseline

    [complexity]
    threshold = 15       # cyclomatic complexity above which a function is reported

    [[suppress]]
    rule = "B608"
    path = "src/db.py"
    reason = "column names come from a fixed allow-list; values use ? placeholders"

Unknown sections and keys do not stop the scan: they are listed as warnings
(a typo such as `fail_ob` would otherwise be silently ignored).
"""

from __future__ import annotations

import difflib
import fnmatch
import os
import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

CONFIG_FILENAME = ".tcv.toml"
SEVERITIES = ("critical", "high", "medium", "low", "info")
FORNITORI_AI = ("anthropic", "locale")
MAX_CONFIG_BYTES = 1024 * 1024

# Every section and key understood by load_config. Anything else is a warning.
KNOWN_KEYS: dict[str, set[str]] = {
    "scan": {"exclude", "disable", "timeout", "jobs", "untrusted"},
    "semgrep": {"config", "bundled_rules"},
    "gate": {"fail_on", "only_new", "fail_on_tool_error", "fail_on_sla", "require"},
    "complexity": {"threshold"},
    "types": {"check_untyped", "pyright"},
    "dependencies": {"online", "licenze_online"},
    "tests": {"enabled", "command", "timeout"},
    "mutation": {"enabled", "timeout"},
    "links": {"online"},
    "todo": {"days"},
    "ai": {"fornitore", "indirizzo", "modello", "solo_locale"},
    "cache": {"enabled", "ttl_hours", "directory"},
    "trivy": {"misconfig", "immagini"},
    "trufflehog": {"enabled"},
    "phpstan": {"level"},
    "flawfinder": {"minlevel"},
    "capa": {"max_mb"},
    "typescript": {"dipendenze"},
    "spotbugs": {"classes", "findsecbugs_jar"},
    "suppress": {"rule", "reason", "path", "tool", "scade", "expires", "fino_alla_versione", "until_version",
                 "fino_alla_correzione"},
    "contesto": {"esposto"},
    "generale": {"lingua"},  # lingua dei messaggi (vedi tcv.lingua); non entra in Config
    # strumenti esterni dichiarati (vedi PLUGIN.md); le chiavi le controlla tcv.plugin
    "ambiente": {"passa"},
    "sla": {"attivo", "avvisa", "critical", "high", "medium", "low", "info"},
    "severita": set(),   # chiavi libere: le regole (strumento/regola o regola), controllate da _severita
    "gitleaks": {"online"},
    "plugin": {"nome", "descrizione", "comando", "formato", "uscita", "quando", "categoria", "gravita", "timeout",
               "codici_ok", "esegue_codice_del_progetto", "cache", "installa"},
}

# Chiavi fuori dalle sezioni.
TOP_LEVEL = {"extends"}
SLA_PREDEFINITI = {"critical": 7, "high": 30, "medium": 90, "low": 180}
MAX_BASI = 5  # extends uno dentro l'altro al massimo

# Environment variables: name -> (description, kind). Empty values are ignored.
ENV_VARS = {
    "TCV_FAIL_ON": ("soglia del gate: critical, high, medium, low, info o none", "severity"),
    "TCV_ONLY_NEW": ("con --baseline il gate considera solo i problemi nuovi", "bool"),
    "TCV_FAIL_ON_TOOL_ERROR": ("esce con codice 3 se uno strumento fallisce", "bool"),
    "TCV_FAIL_ON_SLA": ("esce con codice 1 se un problema di sicurezza e' fuori SLA", "bool"),
    "TCV_JOBS": ("strumenti eseguiti in parallelo", "int"),
    "TCV_TIMEOUT": ("secondi massimi per ogni strumento", "int"),
    "TCV_CACHE": ("riusa i risultati degli strumenti se il progetto non e' cambiato (predefinito: si')", "bool"),
    "TCV_TS_DIPENDENZE": ("installa: per tsc installa le dipendenze del progetto (senza script) se mancano", "str"),
    "TCV_REGOLE_INCLUSE": ("Opengrep solo con le regole di TCV, senza scaricare quelle del registro (piu' veloce)", "bool"),
    "TCV_UNTRUSTED": ("progetto non fidato: non esegue il codice del progetto", "bool"),
    "TCV_EXCLUDE": ("cartelle o glob in piu' da escludere, separati da virgola", "list"),
    "TCV_DISABLE": ("strumenti in piu' da non eseguire, separati da virgola", "list"),
}


TEMPLATE = """# Configurazione di THE CODE VERIFIER per questo progetto.
# Tutte le sezioni sono facoltative. Una chiave sconosciuta viene segnalata, non bloccata.

# Una configurazione comune da cui partire (questa vale sopra: le soppressioni si sommano). Un percorso, oppure
# "tcv:nome" per basi/nome.tcv.toml nella cartella di TCV. Va prima di ogni [sezione].
# extends = "../comune.tcv.toml"

[scan]
# Cartelle (con / finale) o glob da non analizzare.
exclude = []
# Strumenti da non eseguire, es. ["ruff", "checkov"]. Elenco completo: tcv tools
disable = []
# Secondi massimi per ogni strumento.
# timeout = 1800

[semgrep]
# Regole Opengrep/Semgrep aggiuntive (registry o file locali). Default: ["p/default"]
# config = ["p/python", "regole/nostre.yml"]
# Regole incluse in THE CODE VERIFIER (taint su Python).
bundled_rules = true

[gate]
# Gravita' che fa terminare `tcv scan` con codice 1 (utile in CI): critical, high, medium, low, info
# fail_on = "high"
# Con --baseline, considera solo i problemi nuovi.
only_new = false
# Esce con codice 3 se uno strumento non riesce a girare (copertura incompleta).
fail_on_tool_error = false
# Esce con codice 1 se un problema di sicurezza e' oltre la sua scadenza ([sla]).
# fail_on_sla = true
# Strumenti che devono girare per forza: se uno manca o fallisce, codice 3.
# require = ["gitleaks", "zizmor"]

[sla]
# Giorni per correggere un problema di sicurezza dalla prima volta che compare; poi report e cruscotto lo segnano
# «fuori SLA». 0 = nessuna scadenza per quella gravita'. Il gate fallisce solo con fail_on_sla.
# critical = 7
# high = 30
# medium = 90
# low = 180
# Avviso su Telegram il giorno prima della scadenza (solo se le notifiche sono configurate).
# avvisa = true

[severita]
# Gravita' cambiata per una regola: "strumento/regola", "regola" o "strumento/*". Resta una nota nel risultato.
# "ruff/E501" = "info"

[complexity]
# Funzioni Python con complessita' ciclomatica superiore vengono segnalate.
threshold = 15

[types]
# mypy controlla anche le funzioni senza annotazioni di tipo (piu' errori trovati).
check_untyped = true
# pyright (vede errori che mypy non vede) anche se il progetto non lo configura (pyrightconfig.json, [tool.pyright]).
# pyright = false

[dependencies]
# Interroga PyPI e npm per trovare pacchetti abbandonati, ritirati o deprecati (richiede rete).
online = false
# Licenze dei pacchetti non installati, chieste a deps.dev (solo nomi e versioni, come fa osv-scanner).
# licenze_online = true

[trufflehog]
# Segreti verificati: trufflehog chiede ai servizi (GitHub, AWS, Slack...) se i segreti trovati funzionano
# ancora. Manda loro i segreti: spento per impostazione predefinita, mai con --untrusted.
# enabled = true

[gitleaks]
# Per un segreto gia' inviato al remoto, chiede a GitHub (gh autenticato, solo il nome owner/repo) se il
# repository e' pubblico: allora la chiave va revocata subito. Mai con --untrusted.
# online = true

[trivy]
# Immagini Docker gia' costruite da analizzare con trivy image (pacchetti del sistema e delle librerie
# dentro l'immagine). Serve Docker; senza, TCV lo dice e va avanti.
# immagini = ["mia-app:latest"]

[cache]
# Riusa i risultati degli strumenti se nessun file del progetto e' cambiato (la chiave copre il contenuto di
# ogni file, la versione dello strumento e le impostazioni). Acceso per impostazione predefinita.
enabled = true
# ttl_hours = 24

[tests]
# Esegue i test del progetto (pytest) con la copertura: test falliti e funzioni
# complesse mai eseguite dai test diventano risultati. ATTENZIONE: i test eseguono
# il codice del progetto (es. chiamate a broker o API): abilitare solo se sono sicuri.
enabled = false
# command = ["pytest", "-q", "tests/unit"]   # default: pytest -q
# timeout = 1800

[mutation]
# Mutation testing (mutmut per Python, Stryker per JavaScript/TypeScript): cambia il codice a piccoli passi e
# guarda se i collaudi se ne accorgono. Esegue i collaudi del progetto tante volte: lento, e solo se sicuri.
enabled = false
# timeout = 3600

[links]
# lychee controlla anche i link verso internet nella documentazione (senza: solo file e ancore locali).
online = false

[todo]
# TODO, FIXME, XXX e HACK piu' vecchi di questi giorni (data da git blame) vengono segnalati.
days = 180

[contesto]
# Dove gira il programma: "internet" (raggiungibile dalla rete) o "locale" (solo su questo computer). Con "locale"
# gli avvisi delle dipendenze attaccabili solo dalla rete scendono di un gradino, con il perche'.
# esposto = "locale"

[ambiente]
# Gli strumenti lanciati (e i collaudi, i build.rs, i plugin) non ricevono le variabili con nomi da segreto
# (*TOKEN*, *SECRET*, *PASSWORD*, *_KEY, AWS_*, DATABASE_URL...). Quelle che servono ai collaudi del progetto
# si nominano qui; mai con --untrusted.
# passa = ["DATABASE_URL"]

[ai]
# Chi scrive i verdetti e le correzioni AI: "anthropic" (Claude, predefinito) o "locale", un modello sul PC con
# un server compatibile con le API di OpenAI (llama-server): niente codice esce dal computer, costo zero.
# fornitore = "locale"
# indirizzo = "http://127.0.0.1:8091/v1"
# modello = "Qwen3.5-9B"
# Solo indirizzi di questo PC (127.0.0.1, localhost, ::1); false per un server su un altro computer (mai con
# --untrusted).
# solo_locale = true

# Esempio di soppressione: il motivo e' obbligatorio e compare nel report.
# [[suppress]]
# rule = "B608"
# path = "src/db.py"
# reason = "i nomi di colonna vengono da un elenco fisso; i valori passano come ?"
# Per una dipendenza vulnerabile senza versione corretta: la soppressione decade quando la correzione esce.
# [[suppress]]
# rule = "GHSA-xxxx-xxxx-xxxx"
# reason = "nessuna versione corretta; la funzione colpita non si usa"
# fino_alla_correzione = true
"""


@dataclass
class Suppression:
    rule: str
    reason: str
    path: str | None = None  # glob, relative to project root
    tool: str | None = None  # only findings of this tool
    scade: str | None = None  # una data (2027-03-31) o una versione del progetto (2.0): poi l'avviso torna
    fino_alla_correzione: bool = False  # dipendenze: decade quando esce una versione corretta (fixed_in)
    origine: str = ".tcv.toml"  # dove e' scritta (osv-scanner.toml per [[IgnoredVulns]])

    def matches(self, rule_id: str, path: str | None, tool: str | None = None) -> bool:
        if self.tool and tool and self.tool.lower() != tool.lower():
            return False
        if not (rule_id == self.rule or rule_id.endswith("." + self.rule)):
            return False
        if self.path is None:
            return True
        return path is not None and fnmatch.fnmatch(path, self.path)


@dataclass
class Config:
    exclude: list[str] = field(default_factory=list)
    disable: list[str] = field(default_factory=list)
    semgrep_config: list[str] = field(default_factory=list)
    suppressions: list[Suppression] = field(default_factory=list)
    gate_fail_on: str | None = None
    gate_only_new: bool = False
    gate_fail_on_tool_error: bool = False
    gate_fail_on_sla: bool = False         # il gate fallisce con un problema di sicurezza fuori SLA
    gate_require: list[str] = field(default_factory=list)  # strumenti che devono girare, se no esito negativo
    sla_attivo: bool = True
    sla_giorni: dict[str, int] = field(default_factory=lambda: dict(SLA_PREDEFINITI))
    sla_avvisa: bool = True                # avviso su Telegram il giorno prima (solo se Telegram e' configurato)
    severita: dict[str, str] = field(default_factory=dict)  # [severita] "ruff/E501" = "info"
    gitleaks_online: bool = False          # chiede a GitHub (gh) se il repository e' pubblico
    basi: list[str] = field(default_factory=list)  # da dove viene la configurazione (extends, ramo di destinazione)
    complexity_threshold: int = 15
    types_check_untyped: bool = True
    deps_online: bool = False
    licenze_online: bool = True            # licenze da deps.dev per i pacchetti non installati
    tests_enabled: bool = False
    tests_command: list[str] = field(default_factory=list)
    tests_timeout: int = 1800
    types_pyright: bool = False            # pyright anche se il progetto non lo configura
    mutation_enabled: bool = False         # mutmut / Stryker: eseguono i collaudi del progetto
    mutation_timeout: int = 3600
    links_online: bool = False             # lychee anche sui link verso internet
    esposto: str | None = None             # [contesto] esposto: "internet", "locale" o None (non detto)
    todo_days: int = 180                   # eta' oltre la quale un TODO/FIXME viene segnalato
    ai_fornitore: str = "anthropic"        # "locale": verdetti e correzioni AI da un modello sul PC
    ai_indirizzo: str = "http://127.0.0.1:8091/v1"
    ai_modello: str = "Qwen3.5-9B"
    ai_solo_locale: bool = True            # il modello locale solo su questo PC
    bundled_rules: bool = True
    timeout: int = 1800
    jobs: int | None = None
    untrusted: bool = False
    cache_enabled: bool = True             # la chiave copre il contenuto di ogni file: riusare e' sicuro
    cache_ttl_hours: float = 24.0
    cache_dir: str | None = None
    trivy_misconfig: str = "auto"          # auto: only when checkov is not installed
    trivy_immagini: list[str] = field(default_factory=list)  # immagini Docker costruite da analizzare (trivy image)
    trufflehog_enabled: bool = False       # segreti verificati: chiede ai servizi se funzionano ancora
    phpstan_level: int = 5
    flawfinder_minlevel: int = 2
    capa_max_mb: int = 10                  # capa legge il codice macchina: lento sui file grandi
    ts_dipendenze: str = ""                # "installa": tsc installa le dipendenze (senza script) se mancano
    spotbugs_classes: list[str] = field(default_factory=list)
    spotbugs_plugin: str | None = None
    plugin: list = field(default_factory=list)  # [[plugin]]: tcv.plugin.Dichiarazione, solo se il progetto e' fidato
    ambiente_passa: list[str] = field(default_factory=list)  # variabili segrete da far arrivare agli strumenti
    source: Path | None = None
    warnings: list[str] = field(default_factory=list)
    # Strumenti chiesti per nome (--only, strumenti=...): quelli spenti di default partono lo stesso.
    richiesti: set[str] = field(default_factory=set)

    def effective(self) -> dict:
        """The configuration actually used, for `tcv config` and the report."""
        return {
            "file": str(self.source) if self.source else None,
            "scan": {"exclude": self.exclude, "disable": self.disable, "timeout": self.timeout,
                     "jobs": self.jobs, "untrusted": self.untrusted},
            "semgrep": {"config": self.semgrep_config, "bundled_rules": self.bundled_rules},
            "gate": {"fail_on": self.gate_fail_on, "only_new": self.gate_only_new,
                     "fail_on_tool_error": self.gate_fail_on_tool_error, "fail_on_sla": self.gate_fail_on_sla,
                     "require": self.gate_require},
            "sla": {"attivo": self.sla_attivo, "avvisa": self.sla_avvisa, **self.sla_giorni},
            "severita": dict(self.severita),
            "gitleaks": {"online": self.gitleaks_online},
            "basi": list(self.basi),
            "complexity": {"threshold": self.complexity_threshold},
            "types": {"check_untyped": self.types_check_untyped, "pyright": self.types_pyright},
            "dependencies": {"online": self.deps_online, "licenze_online": self.licenze_online},
            "tests": {"enabled": self.tests_enabled, "command": self.tests_command,
                      "timeout": self.tests_timeout},
            "mutation": {"enabled": self.mutation_enabled, "timeout": self.mutation_timeout},
            "links": {"online": self.links_online},
            "todo": {"days": self.todo_days},
            "contesto": {"esposto": self.esposto},
            "ai": {"fornitore": self.ai_fornitore, "indirizzo": self.ai_indirizzo, "modello": self.ai_modello,
                   "solo_locale": self.ai_solo_locale},
            "cache": {"enabled": self.cache_enabled, "ttl_hours": self.cache_ttl_hours,
                      "directory": self.cache_dir},
            "trivy": {"misconfig": self.trivy_misconfig, "immagini": self.trivy_immagini},
            "trufflehog": {"enabled": self.trufflehog_enabled},
            "phpstan": {"level": self.phpstan_level},
            "flawfinder": {"minlevel": self.flawfinder_minlevel},
            "capa": {"max_mb": self.capa_max_mb},
            "typescript": {"dipendenze": self.ts_dipendenze},
            "spotbugs": {"classes": self.spotbugs_classes, "findsecbugs_jar": self.spotbugs_plugin},
            "suppress": [{"rule": s.rule, "path": s.path, "tool": s.tool, "reason": s.reason, "scade": s.scade,
                          "fino_alla_correzione": s.fino_alla_correzione}
                         for s in self.suppressions],
            "plugin": [{"nome": d.nome, "comando": d.comando, "formato": d.formato} for d in self.plugin],
            "ambiente": {"passa": self.ambiente_passa},
            "warnings": self.warnings,
        }


def _suggest(word: str, options) -> str:
    near = difflib.get_close_matches(word, sorted(options), n=1)
    return f" (forse '{near[0]}'?)" if near else ""


def _unknown_keys(data: dict) -> list[str]:
    out = []
    for section, body in data.items():
        if section in TOP_LEVEL or section == "severita":
            continue
        if section not in KNOWN_KEYS:
            out.append(f"{CONFIG_FILENAME}: sezione sconosciuta [{section}], ignorata"
                       + _suggest(section, KNOWN_KEYS))
            continue
        items = body if isinstance(body, list) else [body]
        for item in items:
            if not isinstance(item, dict):
                continue
            for key in item:
                if key not in KNOWN_KEYS[section]:
                    out.append(f"{CONFIG_FILENAME}: chiave sconosciuta [{section}].{key}, ignorata"
                               + _suggest(key, KNOWN_KEYS[section]))
    return out


def _int(value, what: str, lo: int, hi: int) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        raise ValueError(f"{what} deve essere un numero intero tra {lo} e {hi}")
    try:
        n = int(value)
    except ValueError:
        raise ValueError(f"{what} deve essere un numero intero tra {lo} e {hi}") from None
    if not lo <= n <= hi:
        raise ValueError(f"{what} deve essere un numero intero tra {lo} e {hi}")
    return n


def _str_list(value, what: str) -> list[str]:
    if isinstance(value, str):
        return [value]
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ValueError(f"{what} deve essere una lista di testi")
    return list(value)


def _immagini(value, what: str) -> list[str]:
    """Nomi di immagini Docker (nome:tag, registro/nome@sha256:...): niente spazi e niente '-' all'inizio, perche'
    diventano argomenti della riga di comando."""
    nomi = _str_list(value, what)
    for n in nomi:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/:@+-]{0,254}", n):
            raise ValueError(f"{what}: {n!r} non e' il nome di un'immagine Docker")
    return nomi


def read_toml(path: Path) -> dict:
    if path.stat().st_size > MAX_CONFIG_BYTES:
        raise ValueError(f"{path.name}: file troppo grande")
    with path.open("rb") as fh:
        try:
            return tomllib.load(fh)
        except tomllib.TOMLDecodeError as exc:
            raise ValueError(f"{path.name} non valido: {exc}") from exc


# ---------------------------------------------------------------- da dove si legge la configurazione
class Fonte:
    """Un .tcv.toml da leggere: un file sul disco, oppure un file in un riferimento git (il ramo di destinazione
    di una pull request), letto con `git show RIF:./percorso` dalla cartella del progetto."""

    def __init__(self, percorso: Path, rif: str | None = None, cartella: Path | None = None):
        self.percorso, self.rif, self.cartella = percorso, rif, cartella

    def __str__(self) -> str:
        return f"{self.rif}:{self.percorso.as_posix()}" if self.rif else str(self.percorso)

    def testo(self) -> str | None:
        if self.rif is None:
            if not self.percorso.is_file():
                return None
            if self.percorso.stat().st_size > MAX_CONFIG_BYTES:
                raise ValueError(f"{self.percorso.name}: file troppo grande")
            return self.percorso.read_text(encoding="utf-8")
        return testo_in_git(self.cartella or Path("."), self.rif, self.percorso.as_posix())

    def vicino(self, valore: str) -> Fonte:
        """Il file di extends: `tcv:nome` (le basi nella cartella di TCV), un percorso assoluto, o un percorso
        relativo a questo file (nello stesso riferimento git, se viene da li')."""
        if valore.startswith("tcv:"):
            nome = valore[4:]
            if not re.fullmatch(r"[\w.-]{1,80}", nome) or nome.startswith("."):
                raise ValueError(f"extends: {valore!r}: dopo tcv: va il nome di una base (lettere, cifre, . _ -)")
            return Fonte(cartella_basi() / f"{nome}.tcv.toml")
        p = Path(valore).expanduser()
        if p.is_absolute():
            return Fonte(p)
        if self.rif is not None:  # nel riferimento: relativo alla cartella del file, senza uscire dal repository
            dentro = (self.percorso.parent / p).as_posix()
            if dentro.startswith("../") or "/../" in dentro:
                raise ValueError(f"extends: {valore!r} esce dal repository")
            return Fonte(Path(dentro), self.rif, self.cartella)
        return Fonte((self.percorso.parent / p).resolve())


def cartella_basi() -> Path:
    from tcv import luoghi
    return luoghi.base() / "basi"


def testo_in_git(cartella: Path, rif: str, percorso: str) -> str | None:
    """Un file com'e' in un riferimento git (None se li' non c'e'). Errore se il riferimento non esiste."""
    from tcv.runner import run, which
    git = which("git")
    if not git:
        raise ValueError("serve git per leggere la configurazione da un riferimento")
    if not re.fullmatch(r"[\w./@{}^~+-]{1,200}", rif) or rif.startswith("-"):
        raise ValueError(f"riferimento git non valido: {rif!r}")
    if run([git, "rev-parse", "--verify", "--quiet", f"{rif}^{{commit}}"], cwd=cartella, timeout=60).returncode != 0:
        raise ValueError(f"riferimento git sconosciuto: {rif}")
    res = run([git, "show", f"{rif}:./{percorso}"], cwd=cartella, timeout=60)
    if res.returncode != 0:
        return None
    if len(res.stdout.encode("utf-8")) > MAX_CONFIG_BYTES:
        raise ValueError(f"{percorso}: file troppo grande")
    return res.stdout


def tracciato(cartella: Path, nome: str) -> bool | None:
    """Il file e' nel repository git (True), fuori (False: scritto qui, da chi usa TCV), o non si sa (None)."""
    from tcv.runner import run, which
    git = which("git")
    if not git or not (cartella / nome).exists():
        return None
    res = run([git, "ls-files", "--error-unmatch", "--", nome], cwd=cartella, timeout=60)
    if res.returncode == 0:
        return True
    dentro = run([git, "rev-parse", "--is-inside-work-tree"], cwd=cartella, timeout=60)
    return False if dentro.returncode == 0 and dentro.stdout.strip() == "true" else None


def _unisci(base: dict, sopra: dict) -> dict:
    """La configurazione `sopra` su `base`: le sezioni si uniscono chiave per chiave (vince sopra); le liste di
    tabelle ([[suppress]], [[plugin]]) si sommano."""
    out = dict(base)
    for k, v in sopra.items():
        if k in ("suppress", "plugin") and isinstance(v, list) and isinstance(out.get(k), list):
            out[k] = out[k] + v
        elif isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _unisci(out[k], v)
        else:
            out[k] = v
    return out


def leggi_con_basi(fonte: Fonte, catena: list[str] | None = None) -> tuple[dict, list[str]]:
    """Il .tcv.toml di `fonte` con le sue basi (extends), e l'elenco dei file letti (dal piu' generale)."""
    catena = list(catena or [])
    if str(fonte) in catena:
        raise ValueError(f"extends: giro di basi ({' -> '.join(catena + [str(fonte)])})")
    if len(catena) > MAX_BASI:
        raise ValueError(f"extends: piu' di {MAX_BASI} basi una dentro l'altra")
    testo = fonte.testo()
    if testo is None:
        if catena:
            raise ValueError(f"extends: {fonte} non trovato")
        return {}, []
    try:
        data = tomllib.loads(testo)
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"{fonte} non valido: {exc}") from exc
    sopra = data.pop("extends", None)
    if sopra in (None, ""):
        return data, [str(fonte)]
    if not isinstance(sopra, str):
        raise ValueError(f"{fonte}: extends deve essere un testo (un percorso o tcv:nome)")
    base, lette = leggi_con_basi(fonte.vicino(sopra), catena + [str(fonte)])
    return _unisci(base, data), lette + [str(fonte)]


def fonte_fidata(root: Path, base: str | None) -> tuple[Fonte | None, str]:
    """Da dove prendere la configurazione di un progetto non fidato, e perche'. Il .tcv.toml del progetto vale solo
    se non e' nel repository (scritto qui da chi usa TCV): una pull request potrebbe cambiarlo per togliere
    regole, escludere cartelle, abbassare la soglia o sopprimere i propri problemi."""
    if base:
        p = Path(base).expanduser()
        if p.is_file():
            return Fonte(p.resolve()), f"file indicato {p}"
        return Fonte(Path(CONFIG_FILENAME), base, root), f"il .tcv.toml del riferimento {base}"
    if (root / CONFIG_FILENAME).is_file() and tracciato(root, CONFIG_FILENAME) is False:
        return Fonte(root / CONFIG_FILENAME), "il .tcv.toml scritto qui (non e' nel repository)"
    comune = cartella_basi() / "base.tcv.toml"
    if comune.is_file():
        return Fonte(comune), "la base comune di TCV (basi/base.tcv.toml)"
    return None, "i valori predefiniti"


def load_config(root: Path, untrusted: bool = False,
                env: Mapping[str, str] | None = None, base: str | None = None) -> Config:
    """Read `.tcv.toml` (with its `extends`), then apply the TCV_* environment variables.

    With `untrusted` the project's own `.tcv.toml` is not read when it comes from the repository: the settings
    come from `base` (a file or a git reference, e.g. the target branch of a pull request), else from the common
    base of TCV, else the defaults. On top of that the settings that would run code or write outside the
    project are ignored (and listed in the warnings): a downloaded project could otherwise run any command
    through `[tests] command`.
    """
    env = os.environ if env is None else env
    path = root / CONFIG_FILENAME
    gia_non_fidato = untrusted or _truthy("TCV_UNTRUSTED", (env.get("TCV_UNTRUSTED") or "false").strip() or "false")
    avvisi = []
    if gia_non_fidato:
        fonte, perche = fonte_fidata(root, base)
        data, lette = leggi_con_basi(fonte) if fonte else ({}, [])
        if path.is_file() and (fonte is None or fonte.percorso != path):
            avvisi.append(f"progetto non fidato: {CONFIG_FILENAME} del progetto non usato; configurazione da {perche}")
    else:
        data, lette = leggi_con_basi(Fonte(path))
    cfg = _from_dict(data)
    avvisi += _lingua(data)
    cfg.warnings = avvisi + cfg.warnings
    cfg.basi = lette
    cfg.source = path if lette and lette[-1] == str(path) else None
    apply_env(cfg, env)
    dichiarati = list(cfg.plugin)
    if untrusted:
        cfg.untrusted = True
    if cfg.untrusted:
        restrict_untrusted(cfg)
    from tcv.plugin import imposta_progetto
    # tcv.tools.all_tools li aggiunge per la scansione che segue; senza fiducia compaiono come saltati
    imposta_progetto(root, dichiarati)
    return cfg


def _lingua(data: dict) -> list[str]:
    """`[generale] lingua`: la imposta per i messaggi (se mancano --lang e TCV_LANG); un valore sbagliato e' un avviso."""
    from tcv import lingua
    generale = data.get("generale")
    if not isinstance(generale, dict) or "lingua" not in generale:
        return []
    valore = generale.get("lingua")
    if str(valore or "").strip().lower() not in lingua.LINGUE:
        return [lingua.tr("[generale].lingua {valore}: lingua sconosciuta, ignorata (disponibili: {lingue})",
                          valore=repr(valore), lingue=", ".join(lingua.LINGUE))]
    lingua.imposta_da_config(valore)
    return []


def _from_dict(data: dict) -> Config:
    scan = data.get("scan", {})
    semgrep = data.get("semgrep", {})
    gate = data.get("gate", {})
    complexity = data.get("complexity", {})
    tests = data.get("tests", {})
    types = data.get("types", {})
    deps = data.get("dependencies", {})
    cache = data.get("cache", {})
    trivy = data.get("trivy", {})
    phpstan = data.get("phpstan", {})
    flaw = data.get("flawfinder", {})
    capa = data.get("capa", {})
    truffle = data.get("trufflehog", {})
    ts = data.get("typescript", {})
    spot = data.get("spotbugs", {})
    mutation = data.get("mutation", {})
    links = data.get("links", {})
    todo = data.get("todo", {})
    sla = data.get("sla", {})
    ai = data.get("ai", {})
    tests_cmd = _comando_collaudi(tests)
    fail_on = _fail_on(gate)
    sups = _soppressioni(data.get("suppress", []))
    misconfig = _misconfig(trivy)
    jobs = scan.get("jobs")
    esposto = _esposto(data)
    fornitore = _fornitore(ai)
    return Config(
        esposto=esposto,
        exclude=_str_list(scan.get("exclude", []), "[scan].exclude"),
        disable=[d.lower() for d in _str_list(scan.get("disable", []), "[scan].disable")],
        semgrep_config=_str_list(semgrep.get("config", []), "[semgrep].config"),
        bundled_rules=bool(semgrep.get("bundled_rules", True)),
        suppressions=sups,
        gate_fail_on=fail_on,
        gate_only_new=bool(gate.get("only_new", False)),
        gate_fail_on_tool_error=bool(gate.get("fail_on_tool_error", False)),
        gate_fail_on_sla=bool(gate.get("fail_on_sla", False)),
        gate_require=[r.lower() for r in _str_list(gate.get("require", []), "[gate].require")],
        sla_attivo=bool(sla.get("attivo", True)),
        sla_avvisa=bool(sla.get("avvisa", True)),
        sla_giorni=_sla_giorni(sla),
        severita=_severita(data.get("severita", {})),
        gitleaks_online=bool(data.get("gitleaks", {}).get("online", False)),
        complexity_threshold=_int(complexity.get("threshold", 15), "[complexity].threshold", 1, 1000),
        types_check_untyped=bool(types.get("check_untyped", True)),
        types_pyright=bool(types.get("pyright", False)),
        mutation_enabled=bool(mutation.get("enabled", False)),
        mutation_timeout=_int(mutation.get("timeout", 3600), "[mutation].timeout", 60, 86400),
        links_online=bool(links.get("online", False)),
        todo_days=_int(todo.get("days", 180), "[todo].days", 1, 36500),
        ai_fornitore=fornitore,
        ai_indirizzo=_testo_o(ai.get("indirizzo"), "http://127.0.0.1:8091/v1"),
        ai_modello=_testo_o(ai.get("modello"), "Qwen3.5-9B"),
        ai_solo_locale=bool(ai.get("solo_locale", True)),
        deps_online=bool(deps.get("online", False)),
        licenze_online=bool(deps.get("licenze_online", True)),
        tests_enabled=bool(tests.get("enabled", False)),
        tests_command=list(tests_cmd),
        tests_timeout=_int(tests.get("timeout", 1800), "[tests].timeout", 1, 86400),
        timeout=_int(scan.get("timeout", 1800), "[scan].timeout", 10, 86400),
        jobs=_int(jobs, "[scan].jobs", 1, 64) if jobs is not None else None,
        untrusted=bool(scan.get("untrusted", False)),
        cache_enabled=bool(cache.get("enabled", True)),
        cache_ttl_hours=float(_int(cache.get("ttl_hours", 24), "[cache].ttl_hours", 1, 720)),
        cache_dir=cache.get("directory") or None,
        trivy_misconfig=_TRIVY_MISCONFIG[misconfig],
        trivy_immagini=_immagini(trivy.get("immagini", []), "[trivy].immagini"),
        trufflehog_enabled=bool(truffle.get("enabled", False)),
        phpstan_level=_int(phpstan.get("level", 5), "[phpstan].level", 0, 10),
        flawfinder_minlevel=_int(flaw.get("minlevel", 2), "[flawfinder].minlevel", 0, 5),
        capa_max_mb=_int(capa.get("max_mb", 10), "[capa].max_mb", 1, 1000),
        ts_dipendenze=_ts_dipendenze(ts),
        spotbugs_classes=_str_list(spot.get("classes", []), "[spotbugs].classes"),
        spotbugs_plugin=spot.get("findsecbugs_jar") or None,
        plugin=_plugin(data.get("plugin")),
        ambiente_passa=_nomi_variabili(data.get("ambiente", {}).get("passa", []), "[ambiente].passa"),
        warnings=_avvisi_chiavi(data),
    )


# [trivy].misconfig -> Config.trivy_misconfig (True e 1 sono la stessa chiave, come False e 0)
_TRIVY_MISCONFIG = {"auto": "auto", True: "on", False: "off"}


def _comando_collaudi(tests: dict) -> list:
    tests_cmd = tests.get("command", [])
    if isinstance(tests_cmd, str):
        tests_cmd = tests_cmd.split()
    return tests_cmd


def _fail_on(gate: dict) -> str | None:
    fail_on = gate.get("fail_on")
    if fail_on is not None and fail_on not in SEVERITIES:
        raise ValueError(f"{CONFIG_FILENAME}: [gate].fail_on deve essere uno tra {', '.join(SEVERITIES)}")
    return fail_on


def _soppressioni(voci) -> list[Suppression]:
    sups = []
    for item in voci:
        if not isinstance(item, dict) or "rule" not in item or not str(item.get("reason", "")).strip():
            raise ValueError(f"{CONFIG_FILENAME}: ogni [[suppress]] richiede 'rule' e 'reason'")
        scade = item.get("scade") or item.get("expires") or item.get("fino_alla_versione") or item.get("until_version")
        sups.append(Suppression(rule=str(item["rule"]), reason=str(item["reason"]),
                                path=item.get("path"), tool=item.get("tool"),
                                scade=str(scade) if scade is not None else None,
                                fino_alla_correzione=bool(item.get("fino_alla_correzione", False))))
    return sups


def _misconfig(trivy: dict):
    misconfig = trivy.get("misconfig", "auto")
    if misconfig not in ("auto", True, False):
        raise ValueError(f"{CONFIG_FILENAME}: [trivy].misconfig deve essere \"auto\", true o false")
    return misconfig


def _esposto(data: dict) -> str | None:
    esposto = (data.get("contesto") or {}).get("esposto")
    if esposto is not None and esposto not in ("internet", "locale"):
        raise ValueError(f"{CONFIG_FILENAME}: [contesto].esposto deve essere \"internet\" o \"locale\"")
    return esposto


def _fornitore(ai: dict) -> str:
    fornitore = str(ai.get("fornitore", "anthropic")).strip().lower()
    if fornitore not in FORNITORI_AI:
        raise ValueError(f"{CONFIG_FILENAME}: [ai].fornitore deve essere uno tra {', '.join(FORNITORI_AI)}")
    return fornitore


def _testo_o(valore, predefinito: str) -> str:
    return str(valore or predefinito).strip()


def _ts_dipendenze(ts: dict) -> str:
    return str(ts.get("dipendenze", "")) if ts.get("dipendenze", "") in ("", "installa") else ""


def _avvisi_chiavi(data: dict) -> list[str]:
    """Le chiavi sconosciute, tranne quelle di [[plugin]] (le controlla tcv.plugin)."""
    return [w for w in _unknown_keys(data) if not w.startswith(f"{CONFIG_FILENAME}: chiave sconosciuta [plugin]")]


def _sla_giorni(sla: dict) -> dict[str, int]:
    """I giorni per gravita' ([sla]); 0 = nessuna scadenza per quella gravita'."""
    giorni = {}
    for sev in SEVERITIES:
        if sev in sla or sev in SLA_PREDEFINITI:
            n = _int(sla.get(sev, SLA_PREDEFINITI.get(sev, 0)), f"[sla].{sev}", 0, 3650)
            if n:
                giorni[sev] = n
    return giorni


def _severita(voci) -> dict[str, str]:
    """[severita]: regola (strumento/regola, regola, strumento/*) -> gravita'."""
    if not isinstance(voci, dict):
        raise ValueError(f"{CONFIG_FILENAME}: [severita] deve essere una tabella \"regola\" = \"gravita'\"")
    out = {}
    for regola, sev in voci.items():
        if not isinstance(sev, str) or sev.lower() not in SEVERITIES:
            raise ValueError(f"{CONFIG_FILENAME}: [severita].{regola} deve essere uno tra {', '.join(SEVERITIES)}")
        if not str(regola).strip() or len(str(regola)) > 200:
            raise ValueError(f"{CONFIG_FILENAME}: [severita]: regola vuota o troppo lunga")
        out[str(regola).strip()] = sev.lower()
    return out


def _nomi_variabili(value, what: str) -> list[str]:
    nomi = _str_list(value, what)
    for n in nomi:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", n):
            raise ValueError(f"{what}: {n!r} non e' il nome di una variabile d'ambiente")
    return nomi


def _plugin(voci) -> list:
    from tcv.plugin import dal_toml
    return dal_toml(voci, CONFIG_FILENAME)


def _truthy(name: str, value: str) -> bool:
    v = value.strip().lower()
    if v in ("1", "true", "yes", "on", "si"):
        return True
    if v in ("0", "false", "no", "off"):
        return False
    raise ValueError(f"{name}: valore non valido {value!r} (usare true o false)")


def apply_env(cfg: Config, env: Mapping[str, str]) -> None:
    """TCV_* variables override `.tcv.toml`. Empty values count as unset."""
    for nome, applica in _VARIABILI:  # nell'ordine della tabella: la prima sbagliata da' l'errore
        v = env.get(nome)
        if v and v.strip():
            applica(cfg, nome, v.strip())


def _env_fail_on(cfg: Config, nome: str, v: str) -> None:
    v = v.lower()
    if v != "none" and v not in SEVERITIES:
        raise ValueError(f"TCV_FAIL_ON: valore non valido {v!r} "
                         f"(usare {', '.join(SEVERITIES)} o none)")
    cfg.gate_fail_on = None if v == "none" else v


def _env_vero(campo: str):
    def applica(cfg: Config, nome: str, v: str) -> None:
        setattr(cfg, campo, _truthy(nome, v))
    return applica


def _env_intero(campo: str, lo: int, hi: int):
    def applica(cfg: Config, nome: str, v: str) -> None:
        setattr(cfg, campo, _int(v, nome, lo, hi))
    return applica


def _env_testo(campo: str):
    def applica(cfg: Config, nome: str, v: str) -> None:
        setattr(cfg, campo, v)
    return applica


def _env_regole_incluse(cfg: Config, nome: str, v: str) -> None:
    if _truthy(nome, v):
        from tcv.tools.semgrep import BUNDLED_RULES
        cfg.semgrep_config, cfg.bundled_rules = [str(BUNDLED_RULES)], False


def _env_non_fidato(cfg: Config, nome: str, v: str) -> None:
    cfg.untrusted = cfg.untrusted or _truthy(nome, v)  # gia' non fidato: il valore non si guarda nemmeno


def _env_exclude(cfg: Config, nome: str, v: str) -> None:
    cfg.exclude += [e.strip() for e in v.split(",") if e.strip()]


def _env_disable(cfg: Config, nome: str, v: str) -> None:
    cfg.disable += [e.strip().lower() for e in v.split(",") if e.strip()]


def _env_fornitore(cfg: Config, nome: str, v: str) -> None:
    if v.lower() not in FORNITORI_AI:
        raise ValueError(f"TCV_AI_FORNITORE: valore non valido {v!r} (usare {' o '.join(FORNITORI_AI)})")
    cfg.ai_fornitore = v.lower()


_VARIABILI = (
    ("TCV_FAIL_ON", _env_fail_on),
    ("TCV_ONLY_NEW", _env_vero("gate_only_new")),
    ("TCV_FAIL_ON_TOOL_ERROR", _env_vero("gate_fail_on_tool_error")),
    ("TCV_FAIL_ON_SLA", _env_vero("gate_fail_on_sla")),
    ("TCV_JOBS", _env_intero("jobs", 1, 64)),
    ("TCV_TIMEOUT", _env_intero("timeout", 10, 86400)),
    ("TCV_CACHE", _env_vero("cache_enabled")),
    ("TCV_REGOLE_INCLUSE", _env_regole_incluse),
    ("TCV_UNTRUSTED", _env_non_fidato),
    ("TCV_EXCLUDE", _env_exclude),
    ("TCV_DISABLE", _env_disable),
    ("TCV_AI_FORNITORE", _env_fornitore),
    ("TCV_AI_INDIRIZZO", _env_testo("ai_indirizzo")),
    ("TCV_AI_MODELLO", _env_testo("ai_modello")),
)


def restrict_untrusted(cfg: Config) -> None:
    ignored = []
    if cfg.tests_enabled or cfg.tests_command:
        ignored.append("[tests]")
        cfg.tests_enabled, cfg.tests_command = False, []
    if cfg.spotbugs_plugin:
        ignored.append("[spotbugs].findsecbugs_jar")
        cfg.spotbugs_plugin = None
    if cfg.cache_dir:
        ignored.append("[cache].directory")
        cfg.cache_dir = None
    if cfg.plugin:
        ignored.append("[[plugin]]")
        cfg.plugin = []
    if cfg.trufflehog_enabled:  # manderebbe ai servizi i segreti trovati in un progetto di altri
        ignored.append("[trufflehog].enabled")
        cfg.trufflehog_enabled = False
    if cfg.trivy_immagini:      # nomi scelti dal progetto: trivy li cercherebbe in Docker o in un registro
        ignored.append("[trivy].immagini")
        cfg.trivy_immagini = []
    if cfg.mutation_enabled:
        ignored.append("[mutation]")
        cfg.mutation_enabled = False
    if cfg.links_online:
        ignored.append("[links].online")
        cfg.links_online = False
    if cfg.deps_online:         # registri, EPSS, KEV, deps.dev con i nomi scelti da un progetto di altri
        ignored.append("[dependencies].online")
        cfg.deps_online = False
    if cfg.gitleaks_online:  # nome del repository a GitHub per un progetto di altri
        ignored.append("[gitleaks].online")
        cfg.gitleaks_online = False
    if cfg.ambiente_passa:  # darebbe i segreti della persona al codice di altri
        ignored.append("[ambiente].passa")
        cfg.ambiente_passa = []
    if not cfg.ai_solo_locale:  # un progetto di altri manderebbe il codice a un server scelto da lui
        ignored.append("[ai].solo_locale")
        cfg.ai_solo_locale = True
    if ignored:
        cfg.warnings.append("progetto non fidato: ignorate le impostazioni che eseguono codice, scrivono fuori "
                            f"dal progetto o contattano servizi esterni ({', '.join(ignored)})")
