from __future__ import annotations

import json
from pathlib import Path

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.runner import first_line, run
from tcv.tools.base import Tool, ToolFailure
from tcv.lingua import N_, tr

# Only rules that point at probable defects. Pure style (line length,
# import order...) is deliberately left out: it is not what this tool is for.
# DTZ: naive datetimes; S110/S112: errors silently swallowed; RUF006: lost asyncio tasks.
BASE = "F,E9,B,PLE,ASYNC,DTZ,S110,S112,RUF006"

# Regole in piu' (gruppo 9), scelte una per una provandole su THE-QUANT, THE ATLAS, THE STUDIO e TCV: solo quelle
# che trovano difetti. Scartate perche' su quei progetti davano solo falsi allarmi o stile: BLE001 (41, tutte
# eccezioni prese apposta e scritte nel log), PLR0124 (12, tutte `x != x` per riconoscere NaN), PLW2901 (38),
# PLW1510 (89, l'esito si guarda a mano), RUF012 (36, costanti di classe), PERF401 (40, stile).
# Ogni regola: (gravita', cosa succede in parole semplici).
DIFETTI: dict[str, tuple[Severity, str]] = {
    "E722": (Severity.LOW, "un `except:` senza tipo prende anche Ctrl+C e sys.exit(): il programma non si ferma "
                           "quando glielo si chiede"),
    "W605": (Severity.LOW, "sequenza con la barra rovesciata non valida in un testo: oggi da' un avviso, nelle "
                           "prossime versioni di Python un errore; usare r\"...\""),
    "PLW0127": (Severity.LOW, "una variabile assegnata a se stessa: di solito e' un errore di battitura"),
    "PLW0128": (Severity.LOW, "lo stesso nome due volte nello stesso assegnamento: uno dei due valori si perde"),
    "PLW0129": (Severity.MEDIUM, "assert su un testo fisso: e' sempre vero, non controlla niente"),
    "PLW0131": (Severity.LOW, "assegnamento := che non serve a niente: forse si voleva ="),
    "PLW0133": (Severity.MEDIUM, "eccezione creata ma non sollevata (manca raise): l'errore passa sotto silenzio"),
    "PLW0177": (Severity.MEDIUM, "confronto con NaN: e' sempre falso; usare math.isnan()"),
    "PLW0245": (Severity.MEDIUM, "super senza parentesi: non chiama la classe madre"),
    "PLW0406": (Severity.LOW, "il modulo importa se stesso"),
    "PLW0642": (Severity.LOW, "self o cls riassegnati dentro un metodo: l'oggetto non cambia"),
    "PLW0711": (Severity.MEDIUM, "`except A or B` prende solo A: per tutti e due serve `except (A, B)`"),
    "PLW1501": (Severity.MEDIUM, "modo di apertura del file non valido: open() fallisce"),
    "PLW1507": (Severity.LOW, "copy() di os.environ non copia davvero l'ambiente: usare os.environ.copy()"),
    "PLW1508": (Severity.LOW, "valore di riserva di una variabile d'ambiente che non e' un testo"),
    "PLW1514": (Severity.LOW, "file di testo aperto senza encoding: su Windows si legge con la codifica del sistema "
                              "(cp1252) e le lettere accentate scritte in UTF-8 si rompono o fanno fallire la lettura"),
    "PLW1641": (Severity.LOW, "la classe definisce __eq__ ma non __hash__: i suoi oggetti non si possono mettere in "
                              "un set o usare come chiavi di un dict"),
    "PLW2101": (Severity.MEDIUM, "with su un lock creato sul momento: non protegge niente"),
    "PLE1141": (Severity.MEDIUM, "si scorre un dict prendendo due valori: manca .items()"),
    "PLR0206": (Severity.LOW, "property con parametri: non si puo' chiamare"),
    "PLR1704": (Severity.LOW, "un parametro della funzione viene sovrascritto da una variabile locale"),
    "PLR1722": (Severity.LOW, "exit() o quit() non esistono nei programmi impacchettati (PyInstaller) o avviati senza "
                              "il modulo site: usare sys.exit()"),
    "PIE794": (Severity.MEDIUM, "lo stesso campo definito due volte nella classe: vale solo l'ultimo"),
    "PIE796": (Severity.MEDIUM, "due valori uguali nella stessa Enum: il secondo diventa un sinonimo del primo"),
    "RUF008": (Severity.MEDIUM, "valore predefinito modificabile in una dataclass: e' condiviso da tutti gli oggetti"),
    "RUF009": (Severity.LOW, "chiamata di funzione come valore predefinito di una dataclass: viene fatta una sola "
                             "volta e il risultato e' condiviso"),
    "RUF016": (Severity.MEDIUM, "indice di tipo sbagliato: l'accesso fallisce"),
    "RUF017": (Severity.LOW, "sum() di liste: il tempo cresce col quadrato del numero di liste"),
    "RUF018": (Severity.MEDIUM, "assegnamento := dentro un assert: con python -O l'assert sparisce e la variabile non "
                                "viene mai assegnata"),
    "RUF024": (Severity.MEDIUM, "dict.fromkeys con un valore modificabile: tutte le chiavi condividono lo stesso "
                                "oggetto"),
    "RUF026": (Severity.MEDIUM, "default_factory passato come parola chiave a defaultdict: diventa una chiave, non "
                                "la funzione dei valori"),
    "RUF030": (Severity.LOW, "print() come messaggio di un assert: stampa subito e il messaggio dell'errore resta vuoto"),
    "RUF032": (Severity.LOW, "Decimal costruito da un numero decimale: si porta dietro l'errore di arrotondamento "
                             "del float; usare Decimal(\"0.1\")"),
    "RUF033": (Severity.LOW, "valore predefinito in __post_init__: non viene mai usato"),
    "RUF034": (Severity.LOW, "if-else con i due rami uguali: la condizione non serve, o uno dei due rami e' sbagliato"),
    "RUF040": (Severity.LOW, "messaggio dell'assert che non e' un testo"),
    "RUF064": (Severity.MEDIUM, "permessi di file scritti in decimale (644 invece di 0o644): il file riceve permessi "
                                "sbagliati"),
    "NPY001": (Severity.MEDIUM, "alias di NumPy tolti (np.float, np.int...): errore con NumPy 1.24 e successivi"),
    "NPY201": (Severity.MEDIUM, "funzione tolta o spostata in NumPy 2: il codice si rompe con NumPy 2"),
    "PGH005": (Severity.MEDIUM, "metodo di mock scritto male (es. assert_called_once senza parentesi o con un nome "
                                "sbagliato): il collaudo non controlla niente"),
    "T100": (Severity.MEDIUM, "breakpoint o debugger lasciato nel codice: il programma si ferma ad aspettare"),
    "LOG001": (Severity.LOW, "logger creato direttamente invece che con logging.getLogger()"),
    "LOG002": (Severity.LOW, "getLogger(__file__): il nome del logger e' un percorso, le impostazioni non si applicano"),
    "LOG007": (Severity.LOW, "logging.exception con exc_info falso: il traceback dell'errore si perde"),
    "YTT": (Severity.LOW, "confronto sbagliato della versione di Python (sys.version): sbaglia con Python 3.10 e "
                          "successivi"),
}
# Le regole in anteprima di ruff si accendono una per una, in un secondo passaggio: la modalita' anteprima per
# tutte cambierebbe il comportamento delle regole gia' scelte.
PREVIEW = "PLW1514,PLE1141"
SELECT = ",".join([BASE, *(k for k in DIFETTI if k not in PREVIEW.split(","))])

# Severity for probable bugs, by rule prefix (longest prefix wins).
_BUG_SEVERITY = {
    "F821": Severity.HIGH,    # undefined name
    "F811": Severity.MEDIUM,  # redefinition
    "E9": Severity.HIGH,      # syntax / IO errors
    "PLE": Severity.MEDIUM,
    "B": Severity.LOW,
    "F": Severity.LOW,
    "ASYNC": Severity.MEDIUM,
    "S110": Severity.MEDIUM,  # try/except/pass: failures disappear silently
    "S112": Severity.MEDIUM,
    "RUF006": Severity.MEDIUM,
    "DTZ": Severity.LOW,
    **{k: v[0] for k, v in DIFETTI.items()},
}


def _severity(code: str) -> Severity:
    for prefix in sorted(_BUG_SEVERITY, key=len, reverse=True):
        if code.startswith(prefix):
            return _BUG_SEVERITY[prefix]
    return Severity.LOW


def _spiegazione(code: str) -> str:
    for prefix in sorted(DIFETTI, key=len, reverse=True):
        if code.startswith(prefix):
            return DIFETTI[prefix][1]
    return ""


class Ruff(Tool):
    name = "ruff"
    description = N_("Linter Python, limitato ai probabili difetti (non lo stile)")
    executables = ("ruff",)
    cacheable = True
    install = {"any": "pip install ruff"}

    def applicable(self, ctx: ProjectContext):
        return (ctx.has_language("python"), tr("nessun file Python"))

    def cache_options(self, cfg: Config) -> dict:
        return {"select": SELECT, "preview": PREVIEW}

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        base = [exe, "check", ".", "--output-format", "json", "--no-cache", "--exit-zero"]
        if cfg.untrusted:  # ne' i # noqa ne' la configurazione di ruff del progetto (per-file-ignores, exclude)
            base += ["--ignore-noqa", "--isolated"]
        for e in cfg.exclude:
            base += ["--extend-exclude", e.rstrip("/")]
        res = run([*base, "--select", SELECT], cwd=ctx.root)
        if res.timed_out:
            raise ToolFailure("timeout")
        if res.returncode != 0:
            raise ToolFailure(first_line(res.stderr) or f"exit code {res.returncode}")
        findings = parse(res.stdout, ctx)
        detail = f"regole: {BASE} e {len(DIFETTI)} regole di difetti"
        # un ruff vecchio senza le regole in anteprima non deve far perdere il resto
        anteprima = run([*base, "--preview", "--select", PREVIEW], cwd=ctx.root)
        if anteprima.returncode == 0 and not anteprima.timed_out:
            findings += parse(anteprima.stdout, ctx)
        else:
            perche = "timeout" if anteprima.timed_out else (first_line(anteprima.stderr) or "errore")
            detail += f"; regole in anteprima ({PREVIEW}) non eseguite: {perche}"
        return findings, detail


def parse(stdout: str, ctx: ProjectContext) -> list[Finding]:
    try:
        data = json.loads(stdout or "[]")
    except json.JSONDecodeError as exc:
        raise ToolFailure(tr("output non JSON: {errore}", errore=exc)) from exc
    out = []
    for r in data:
        code = r.get("code") or "syntax-error"
        msg = r.get("message", "")
        spiega = _spiegazione(code)
        out.append(Finding(
            tool="ruff",
            rule_id=code,
            message=f"{spiega} ({msg})" if spiega else msg,
            severity=_severity(code),
            category=Category.BUG,
            path=ctx.rel(r.get("filename")),
            line=(r.get("location") or {}).get("row"),
        ))
    return out
