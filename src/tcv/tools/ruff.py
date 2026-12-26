from __future__ import annotations

import json
from pathlib import Path

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.runner import first_line, run
from tcv.tools.base import Tool, ToolFailure, come_argomenti, elenco_parziale
from tcv.lingua import M_, N_, tr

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
    "E722": (Severity.LOW, M_("un `except:` senza tipo prende anche Ctrl+C e sys.exit(): il programma non si ferma "
                              "quando glielo si chiede")),
    "W605": (Severity.LOW, M_("sequenza con la barra rovesciata non valida in un testo: oggi da' un avviso, nelle "
                              "prossime versioni di Python un errore; usare r\"...\"")),
    "PLW0127": (Severity.LOW, M_("una variabile assegnata a se stessa: di solito e' un errore di battitura")),
    "PLW0128": (Severity.LOW, M_("lo stesso nome due volte nello stesso assegnamento: uno dei due valori si perde")),
    "PLW0129": (Severity.MEDIUM, M_("assert su un testo fisso: e' sempre vero, non controlla niente")),
    "PLW0131": (Severity.LOW, M_("assegnamento := che non serve a niente: forse si voleva =")),
    "PLW0133": (Severity.MEDIUM, M_("eccezione creata ma non sollevata (manca raise): l'errore passa sotto silenzio")),
    "PLW0177": (Severity.MEDIUM, M_("confronto con NaN: e' sempre falso; usare math.isnan()")),
    "PLW0245": (Severity.MEDIUM, M_("super senza parentesi: non chiama la classe madre")),
    "PLW0406": (Severity.LOW, M_("il modulo importa se stesso")),
    "PLW0642": (Severity.LOW, M_("self o cls riassegnati dentro un metodo: l'oggetto non cambia")),
    "PLW0711": (Severity.MEDIUM, M_("`except A or B` prende solo A: per tutti e due serve `except (A, B)`")),
    "PLW1501": (Severity.MEDIUM, M_("modo di apertura del file non valido: open() fallisce")),
    "PLW1507": (Severity.LOW, M_("copy() di os.environ non copia davvero l'ambiente: usare os.environ.copy()")),
    "PLW1508": (Severity.LOW, M_("valore di riserva di una variabile d'ambiente che non e' un testo")),
    "PLW1514": (Severity.LOW, M_("file di testo aperto senza encoding: su Windows si legge con la codifica del sistema "
                                 "(cp1252) e le lettere accentate scritte in UTF-8 si rompono o fanno fallire la lettura")),
    "PLW1641": (Severity.LOW, M_("la classe definisce __eq__ ma non __hash__: i suoi oggetti non si possono mettere in "
                                 "un set o usare come chiavi di un dict")),
    "PLW2101": (Severity.MEDIUM, M_("with su un lock creato sul momento: non protegge niente")),
    "PLE1141": (Severity.MEDIUM, M_("si scorre un dict prendendo due valori: manca .items()")),
    "PLR0206": (Severity.LOW, M_("property con parametri: non si puo' chiamare")),
    "PLR1704": (Severity.LOW, M_("un parametro della funzione viene sovrascritto da una variabile locale")),
    "PLR1722": (Severity.LOW, M_("exit() o quit() non esistono nei programmi impacchettati (PyInstaller) o avviati senza "
                                 "il modulo site: usare sys.exit()")),
    "PIE794": (Severity.MEDIUM, M_("lo stesso campo definito due volte nella classe: vale solo l'ultimo")),
    "PIE796": (Severity.MEDIUM, M_("due valori uguali nella stessa Enum: il secondo diventa un sinonimo del primo")),
    "RUF008": (Severity.MEDIUM, M_("valore predefinito modificabile in una dataclass: e' condiviso da tutti gli oggetti")),
    "RUF009": (Severity.LOW, M_("chiamata di funzione come valore predefinito di una dataclass: viene fatta una sola "
                                "volta e il risultato e' condiviso")),
    "RUF016": (Severity.MEDIUM, M_("indice di tipo sbagliato: l'accesso fallisce")),
    "RUF017": (Severity.LOW, M_("sum() di liste: il tempo cresce col quadrato del numero di liste")),
    "RUF018": (Severity.MEDIUM, M_("assegnamento := dentro un assert: con python -O l'assert sparisce e la variabile non "
                                   "viene mai assegnata")),
    "RUF024": (Severity.MEDIUM, M_("dict.fromkeys con un valore modificabile: tutte le chiavi condividono lo stesso "
                                   "oggetto")),
    "RUF026": (Severity.MEDIUM, M_("default_factory passato come parola chiave a defaultdict: diventa una chiave, non "
                                   "la funzione dei valori")),
    "RUF030": (Severity.LOW, M_("print() come messaggio di un assert: stampa subito e il messaggio dell'errore resta vuoto")),
    "RUF032": (Severity.LOW, M_("Decimal costruito da un numero decimale: si porta dietro l'errore di arrotondamento "
                                "del float; usare Decimal(\"0.1\")")),
    "RUF033": (Severity.LOW, M_("valore predefinito in __post_init__: non viene mai usato")),
    "RUF034": (Severity.LOW, M_("if-else con i due rami uguali: la condizione non serve, o uno dei due rami e' sbagliato")),
    "RUF040": (Severity.LOW, M_("messaggio dell'assert che non e' un testo")),
    "RUF064": (Severity.MEDIUM, M_("permessi di file scritti in decimale (644 invece di 0o644): il file riceve permessi "
                                   "sbagliati")),
    "NPY001": (Severity.MEDIUM, M_("alias di NumPy tolti (np.float, np.int...): errore con NumPy 1.24 e successivi")),
    "NPY201": (Severity.MEDIUM, M_("funzione tolta o spostata in NumPy 2: il codice si rompe con NumPy 2")),
    "PGH005": (Severity.MEDIUM, M_("metodo di mock scritto male (es. assert_called_once senza parentesi o con un nome "
                                   "sbagliato): il collaudo non controlla niente")),
    "T100": (Severity.MEDIUM, M_("breakpoint o debugger lasciato nel codice: il programma si ferma ad aspettare")),
    "LOG001": (Severity.LOW, M_("logger creato direttamente invece che con logging.getLogger()")),
    "LOG002": (Severity.LOW, M_("getLogger(__file__): il nome del logger e' un percorso, le impostazioni non si applicano")),
    "LOG007": (Severity.LOW, M_("logging.exception con exc_info falso: il traceback dell'errore si perde")),
    "YTT": (Severity.LOW, M_("confronto sbagliato della versione di Python (sys.version): sbaglia con Python 3.10 e "
                             "successivi")),
}
# Parametri che i framework dichiarano con una chiamata come valore predefinito (FastAPI: Depends(), Query(), Body()...;
# Typer: Option(), Argument()): il framework legge la chiamata come una dichiarazione, non c'e' nessun valore condiviso
# fra le chiamate. B008 li prenderebbe tutti; glielo si dice con extend-immutable-calls, salvo che il progetto abbia
# la sua lista (o estenda un'altra configurazione, che potrebbe averla).
_PARAMETRI_FASTAPI = ("Body", "Cookie", "Depends", "File", "Form", "Header", "Path", "Query", "Security")
CHIAMATE_IMMUTABILI = (*(f"fastapi.{n}" for n in _PARAMETRI_FASTAPI),
                       *(f"fastapi.params.{n}" for n in _PARAMETRI_FASTAPI),
                       "typer.Argument", "typer.Option", "typer.params.Argument", "typer.params.Option")


def _immutabili_del_progetto(root: Path) -> bool:
    """La configurazione di ruff del progetto dice da se' quali chiamate sono immutabili, o ne estende un'altra."""
    import tomllib
    for nome, dentro in ((".ruff.toml", ()), ("ruff.toml", ()), ("pyproject.toml", ("tool", "ruff"))):
        try:
            dati = tomllib.loads((root / nome).read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            continue
        for chiave in dentro:
            dati = dati.get(chiave) if isinstance(dati, dict) else None
        if not isinstance(dati, dict):
            continue
        bugbear = [(dati.get("lint") or {}).get("flake8-bugbear"), dati.get("flake8-bugbear")]
        if dati.get("extend") or any(isinstance(b, dict) and "extend-immutable-calls" in b for b in bugbear):
            return True
    return False


def opzioni_immutabili(root: Path, untrusted: bool) -> list[str]:
    """`--config` con la lista di TCV (con --untrusted ruff ignora la configurazione del progetto: sempre)."""
    if not untrusted and _immutabili_del_progetto(root):
        return []
    lista = ", ".join(f'"{c}"' for c in CHIAMATE_IMMUTABILI)
    return ["--config", f"lint.flake8-bugbear.extend-immutable-calls = [{lista}]"]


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


# Regole di B e F che segnalano lo stile, non un difetto: restano nel report a info, categoria qualita'.
STILE = {
    "B904": M_("raise dentro un except senza `from`: l'errore di partenza non si perde, resta nel traceback come "
               "\"durante la gestione di...\"; con `raise ... from e` (o `from None`) si dice se e' la causa"),
    "F541": M_("f-string senza segnaposto: il testo e' giusto, la f davanti non serve"),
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
        # scansione parziale: solo i file dati. Le esclusioni del progetto valgono anche per loro (--force-exclude),
        # e solo i tipi che ruff guarda da se' nella cartella: un file passato per nome lo leggerebbe come Python
        elenco = elenco_parziale(ctx, (".py", ".pyi", ".ipynb"))
        if elenco == []:
            return [], ""
        dove = ["."] if elenco is None else ["--force-exclude", *come_argomenti(elenco)]
        base = [exe, "check", *dove, "--output-format", "json", "--no-cache", "--exit-zero"]
        if cfg.untrusted:  # ne' i # noqa ne' la configurazione di ruff del progetto (per-file-ignores, exclude)
            base += ["--ignore-noqa", "--isolated"]
        for e in cfg.exclude:
            base += ["--extend-exclude", e.rstrip("/")]
        immutabili = opzioni_immutabili(ctx.root, cfg.untrusted)
        res = run([*base, *immutabili, "--select", SELECT], cwd=ctx.root)
        if immutabili and res.returncode != 0 and not res.timed_out:
            # un ruff vecchio senza --config "chiave = valore": la lista di TCV si perde, il resto no
            immutabili = []
            res = run([*base, "--select", SELECT], cwd=ctx.root)
        if res.timed_out:
            raise ToolFailure("timeout")
        if res.returncode != 0:
            raise ToolFailure(first_line(res.stderr) or f"exit code {res.returncode}")
        findings = parse(res.stdout, ctx)
        detail = tr("regole: {base} e {n} regole di difetti", base=BASE, n=len(DIFETTI))
        base += immutabili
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
        spiega = STILE.get(code) or _spiegazione(code)
        out.append(Finding(
            tool="ruff",
            rule_id=code,
            message=M_("{spiegazione} ({msg})", spiegazione=spiega, msg=msg) if spiega else msg,
            severity=Severity.INFO if code in STILE else _severity(code),
            category=Category.QUALITY if code in STILE else Category.BUG,
            path=ctx.rel(r.get("filename")),
            line=(r.get("location") or {}).get("row"),
        ))
    return out
