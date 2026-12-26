"""Le correzioni che gli strumenti lanciati da TCV sanno fare da soli, mostrate come diff e applicate come le altre
correzioni di `tcv fix` (`correzioni.list`, `correzioni.applica`).

Ogni strumento corregge in una copia provvisoria dei file che servono (mai nella cartella vera); TCV confronta la
copia con l'originale e ne fa una correzione per pezzo cambiato, con la regola dello strumento che l'ha chiesta
(`ruff/F632`). Poi la prova: riverifica la copia con lo stesso strumento, e la correzione resta solo se il
problema sparisce e non ne compaiono altri (per Python il file deve anche leggersi).

Sicure (si applicano con «tutte») sono solo quelle che lo strumento stesso dice sicure: ruff senza
`--unsafe-fixes`, zizmor `--fix=safe`, le correzioni automatiche di ESLint (non i suggerimenti) e quelle che
clippy marca come applicabili a macchina. Le altre (ruff `--unsafe-fixes`, zizmor `--fix=unsafe-only`, shellcheck,
PSScriptAnalyzer, il campo `fix` delle regole di Opengrep) si vedono come proposta e si applicano solo scelte per
id. Non si propongono le correzioni che zittiscono lo strumento senza correggere (ruff B905 e B912 aggiungono
`strict=False`, PLW1514 `encoding="locale"`, B007 rinomina la variabile) ne' quelle che TCV fa gia' meglio
(zizmor artipacked e template-injection: `checkout-token` guarda prima se il job usa git push,
`template-injection` sposta il testo in una variabile d'ambiente anche fuori dagli script). Le righe con `tcv: ignore` non si
toccano.

clippy compila il progetto (esegue build.rs e le macro): parte solo chiesto per nome (`--only clippy`) e mai con
`--untrusted`. ESLint usa la configurazione del progetto (codice del progetto) solo se fidato, con
`--fix-type problem` (niente stile); altrimenti le regole di difetti di TCV.
"""

from __future__ import annotations

import ast
import json
import os
import re
import shutil
import tempfile
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from tcv.lingua import tr

REGOLE: tuple[str, ...] = ("ruff", "zizmor", "opengrep", "eslint", "shellcheck", "psscriptanalyzer", "clippy")
# solo chiesti per nome: clippy compila il progetto, Opengrep rifa' tutta la scansione (minuti, e le regole del
# registro vengono dalla rete)
SOLO_SU_RICHIESTA = ("clippy", "opengrep")
ESEGUONO_IL_PROGETTO = ("clippy",)       # mai con --untrusted
RUFF_ESCLUSE = {"B905", "B912", "PLW1514", "B007", "F841"}
ZIZMOR_GIA_DI_TCV = {"artipacked", "template-injection"}
_CONFIG_RUFF = ("pyproject.toml", "ruff.toml", ".ruff.toml")
_IGNORATA = re.compile(r"tcv:\s*ignore", re.IGNORECASE)
_GIA_DI_TCV = {f"zizmor/{i}" for i in ZIZMOR_GIA_DI_TCV}


@dataclass
class Cambio:
    """Un file come lo vuole uno strumento. `etichette`: (riga, regola, motivo, sicura) dei problemi che lo
    strumento ha corretto, per dare a ogni pezzo cambiato la sua regola; senza, valgono regola e motivo."""
    rel: str
    nuovo: str
    regola: str
    motivo: str
    sicura: bool
    etichette: list[tuple[int, str, str, bool]] = field(default_factory=list)
    solo_etichettate: bool = False  # i pezzi senza un problema dello strumento accanto si lasciano


class Copia:
    """Una cartella provvisoria con i file del progetto che servono, negli stessi percorsi: gli strumenti che
    correggono scrivendo sui file lavorano qui. Va chiusa."""

    def __init__(self, root: Path, intera: bool = False):
        self.root = root
        self.dir = Path(tempfile.mkdtemp(prefix="tcv-correzioni-"))
        if intera:
            from tcv.correzioni_ai import copia_progetto
            try:
                copia_progetto(root, self.dir)
            except BaseException:
                self.chiudi()
                raise

    def percorso(self, rel: str) -> Path:
        path = (self.dir / rel).resolve()
        if not path.is_relative_to(self.dir.resolve()):
            raise ValueError(f"{rel}: fuori dalla copia")
        return path

    def scrivi(self, rel: str, testo: str) -> None:
        path = self.percorso(rel)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(testo, encoding="utf-8", newline="")

    def leggi(self, rel: str) -> str | None:
        try:
            dati = self.percorso(rel).read_bytes()
        except OSError:
            return None
        try:
            return dati.decode("utf-8")  # il BOM resta, come nel testo originale letto da _testo
        except UnicodeDecodeError:
            return None

    def configurazioni(self, rel: str, nomi: tuple[str, ...]) -> None:
        """Copia i file di configurazione (pyproject.toml...) delle cartelle da quella del file fino al progetto."""
        cartella = PurePosixPath(rel).parent
        while True:
            for nome in nomi:
                sorgente = self.root / cartella / nome
                if sorgente.is_file() and not self.percorso(str(cartella / nome)).exists():
                    self.percorso(str(cartella / nome)).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(sorgente, self.percorso(str(cartella / nome)))
            if str(cartella) in ("", "."):
                return
            cartella = cartella.parent

    def chiudi(self) -> None:
        shutil.rmtree(self.dir, ignore_errors=True)


def _eseguibile(nome: str) -> str | None:
    from tcv.tools import all_tools

    strumento = next((t for t in all_tools() if t.name == nome), None)
    try:
        return strumento.executable() if strumento else None
    except OSError:
        return None


def _testo(root: Path, rel: str) -> str | None:
    from tcv.correzioni import _nel_progetto

    path = _nel_progetto(root, rel)
    try:
        return path.read_bytes().decode("utf-8") if path and path.is_file() else None
    except (OSError, UnicodeDecodeError):
        return None


def _uguali(a: str, b: str) -> bool:
    return a.replace("\r\n", "\n") == b.replace("\r\n", "\n")


def _json(testo: str, vuoto):
    try:
        return json.loads(testo or "null") or vuoto
    except ValueError:
        return vuoto


# ===================================================================== ruff
def _ruff(root: Path, ctx, cfg, note: list[str]) -> list[Cambio]:
    exe = _eseguibile("ruff")
    if not exe or not ctx.has_language("python"):
        return []
    base = [exe, "check", ".", "--output-format", "json", "--no-cache", "--exit-zero"]
    for e in cfg.exclude:
        base += ["--extend-exclude", e.rstrip("/")]
    da_correggere = _ruff_da_correggere(root, ctx, base, note)
    if not da_correggere:
        return []
    out: list[Cambio] = []
    copia = Copia(root)
    try:
        contati: dict[tuple[str, bool], Counter] = {}
        for (rel, codice), (visti, messaggio) in sorted(da_correggere.items()):
            out += _ruff_regola(root, copia, exe, rel, codice, visti, messaggio, contati, note)
    finally:
        copia.chiudi()
    return out


def _ruff_da_correggere(root: Path, ctx, base: list[str], note: list[str]) -> dict[tuple[str, str], tuple[set[str], str]]:
    """(file, regola) -> (applicabilita' viste, messaggio) delle correzioni che ruff dice di saper fare; vuoto (con
    la nota) se il giro delle regole di base non riesce."""
    from tcv.runner import first_line, run
    from tcv.tools import ruff as R

    da_correggere: dict[tuple[str, str], tuple[set[str], str]] = {}
    for scelte, con_anteprima in ((R.SELECT, False), (R.PREVIEW, True)):
        res = run([*base, *(["--preview"] if con_anteprima else []), "--select", scelte], cwd=root, timeout=600)
        if res.timed_out or res.returncode != 0:
            if not con_anteprima:
                note.append(tr("{chi}: correzioni non calcolate ({errore})", chi="ruff",
                               errore=first_line(res.stderr) or 'timeout'))
                return {}
            continue
        for d in _json(res.stdout, []):
            _ruff_segna(da_correggere, d, ctx)
    return da_correggere


def _ruff_segna(da_correggere: dict[tuple[str, str], tuple[set[str], str]], d: dict, ctx) -> None:
    fix, codice, rel = d.get("fix"), d.get("code"), ctx.rel(d.get("filename"))
    if not fix or not codice or not rel:
        return
    applicabilita = str(fix.get("applicability") or "")
    if applicabilita not in ("safe", "unsafe") or (applicabilita == "unsafe" and codice in RUFF_ESCLUSE):
        return
    visti, _m = da_correggere.setdefault((rel, codice), (set(), str(fix.get("message") or d.get("message"))))
    visti.add(applicabilita)


def _ruff_conta(copia: Copia, exe: str, rel: str, testo: str, con_anteprima: bool) -> Counter | None:
    """I problemi di ruff nel file della copia scritto con `testo`, per regola; None se ruff non riesce."""
    from tcv.runner import run
    from tcv.tools import ruff as R

    copia.scrivi(rel, testo)
    res = run([exe, "check", rel, "--output-format", "json", "--no-cache", "--exit-zero",
               *(["--preview"] if con_anteprima else []),
               "--select", R.PREVIEW if con_anteprima else R.SELECT], cwd=copia.dir, timeout=120)
    if res.timed_out or res.returncode != 0:
        return None
    return Counter(d.get("code") for d in _json(res.stdout, []))


def _ruff_regola(root: Path, copia: Copia, exe: str, rel: str, codice: str, visti: set[str], messaggio: str,
                 contati: dict[tuple[str, bool], Counter], note: list[str]) -> list[Cambio]:
    """Le correzioni di una regola in un file: prima le sicure, poi le altre."""
    from tcv.tools import ruff as R

    originale = _testo(root, rel)
    if originale is None:
        return []
    copia.configurazioni(rel, _CONFIG_RUFF)
    con_anteprima = codice in set(R.PREVIEW.split(","))
    if (rel, con_anteprima) not in contati:
        prima = _ruff_conta(copia, exe, rel, originale, con_anteprima)
        if prima is None:
            return []
        contati[(rel, con_anteprima)] = prima
    prima = contati[(rel, con_anteprima)]
    spiega = R._spiegazione(codice)
    motivo = f"ruff {codice}: {messaggio}" + (f" ({spiega})" if spiega else "")
    out = []
    for sicura, applicabilita in ((True, "safe"), (False, "unsafe")):
        if applicabilita not in visti:
            continue
        cambio = _ruff_prova(copia, exe, rel, codice, originale, prima, con_anteprima, sicura, motivo, note)
        if cambio is not None:
            out.append(cambio)
    return out


def _ruff_prova(copia: Copia, exe: str, rel: str, codice: str, originale: str, prima: Counter, con_anteprima: bool,
                sicura: bool, motivo: str, note: list[str]) -> Cambio | None:
    """La correzione di ruff nella copia, se cambia il file e passa la riverifica."""
    from tcv.runner import run

    copia.scrivi(rel, originale)
    res = run([exe, "check", rel, "--select", codice, "--fix-only", "--no-cache", "--exit-zero", "--quiet",
               *(["--preview"] if con_anteprima else []), *([] if sicura else ["--unsafe-fixes"])],
              cwd=copia.dir, timeout=120)
    nuovo = copia.leggi(rel)
    if res.returncode != 0 or nuovo is None or _uguali(nuovo, originale):
        return None
    perche = _prova_python(rel, nuovo) or _prova_conti(prima, _ruff_conta(copia, exe, rel, nuovo, con_anteprima), codice)
    if perche:
        note.append(tr("{rel}: correzione di {strumento} {codice} scartata: {perche}", rel=rel, strumento="ruff",
                       codice=codice, perche=perche))
        return None
    return Cambio(rel, nuovo, f"ruff/{codice}", motivo, sicura)


def _prova_python(rel: str, testo: str) -> str | None:
    if not rel.endswith((".py", ".pyw")):
        return None
    try:
        ast.parse(testo.removeprefix("\ufeff"))  # il BOM in cima Python lo accetta, ast.parse no
    except (SyntaxError, ValueError) as exc:
        return tr("il file non si legge piu' ({errore})", errore=exc.__class__.__name__)
    return None


def _prova_conti(prima: Counter, dopo: Counter | None, regola: str | None) -> str | None:
    """Il motivo per cui la copia corretta non passa la riverifica, o None: la regola corretta deve calare e
    nessun'altra crescere."""
    if dopo is None:
        return tr("lo strumento non riverifica la copia")
    cresciute = sorted(f"{r} ({prima[r]} -> {n})" for r, n in dopo.items() if n > prima[r])
    if cresciute:
        return tr("compaiono problemi nuovi: ") + ", ".join(cresciute)
    if regola is not None and dopo[regola] >= prima[regola]:
        return tr("{regola} resta ({prima} -> {dopo})", regola=regola, prima=prima[regola], dopo=dopo[regola])
    return None


# ===================================================================== zizmor
def _zizmor(root: Path, ctx, cfg, note: list[str]) -> list[Cambio]:
    from tcv.tools.zizmor import _workflow

    exe = _eseguibile("zizmor")
    file = [f for f in ctx.files if _workflow(f)]
    if not exe or not file:
        return []
    originali = {rel: t for rel in file if (t := _testo(root, rel)) is not None}
    copia = Copia(root)
    out: list[Cambio] = []
    try:
        for nome in ("zizmor.yml", ".github/zizmor.yml"):  # la configurazione di zizmor del progetto
            if (root / nome).is_file() and (t := _testo(root, nome)) is not None:
                copia.scrivi(nome, t)
        _scrivi_tutti(copia, originali)
        prima = _zizmor_analizza(exe, copia, cfg, note)
        if prima is None:
            return []
        trovati = _zizmor_trovati(prima, copia.dir)
        tutti_prima = _zizmor_conti(prima, copia.dir)
        for sicura, modo in ((True, "safe"), (False, "unsafe-only")):
            out += _zizmor_giro(exe, copia, cfg, note, originali, trovati, tutti_prima, sicura, modo)
    finally:
        copia.chiudi()
    return out


def _scrivi_tutti(copia: Copia, testi: dict[str, str]) -> None:
    for rel, t in testi.items():
        copia.scrivi(rel, t)


def _zizmor_analizza(exe: str, copia: Copia, cfg, note: list[str]) -> list[dict] | None:
    from tcv.runner import first_line, run

    res = run([exe, "--format", "json", "--no-exit-codes", "--no-progress", "--offline", "."], cwd=copia.dir,
              timeout=min(cfg.timeout, 600))
    if res.timed_out or not res.stdout.strip().startswith("["):
        note.append(tr("{chi}: correzioni non calcolate ({errore})", chi="zizmor",
                       errore=first_line(res.stderr) or 'timeout'))
        return None
    return _json(res.stdout, [])


def _zizmor_trovati(risultati: list[dict], cartella: Path) -> list[tuple[str | None, int | None, str, bool, str]]:
    """(file, riga, ident, sicura, titolo) di ogni correzione proposta da zizmor (non dei problemi ignorati)."""
    trovati = []
    for x in risultati:
        if x.get("ignored"):
            continue
        rel, riga = _posizione_zizmor(x, cartella)
        for fx in x.get("fixes") or []:
            trovati.append((rel, riga, str(x.get("ident")), fx.get("disposition") == "safe",
                            str(fx.get("title") or x.get("desc") or "")))
    return trovati


def _zizmor_conti(risultati: list[dict], cartella: Path) -> Counter:
    return Counter((_posizione_zizmor(x, cartella)[0], str(x.get("ident"))) for x in risultati if not x.get("ignored"))


def _zizmor_giro(exe: str, copia: Copia, cfg, note: list[str], originali: dict[str, str], trovati: list[tuple],
                 tutti_prima: Counter, sicura: bool, modo: str) -> list[Cambio]:
    """Un giro di `zizmor --fix=<modo>` sui file originali: un Cambio per file corretto che passa la riverifica."""
    from tcv.runner import run

    if not any(t[3] == sicura and t[2] not in ZIZMOR_GIA_DI_TCV for t in trovati):
        return []
    _scrivi_tutti(copia, originali)
    res = run([exe, "--offline", "--no-progress", "--no-exit-codes", f"--fix={modo}", "."], cwd=copia.dir,
              timeout=min(cfg.timeout, 600))
    if res.timed_out:
        note.append(tr("zizmor: correzioni non finite in tempo"))
        return []
    dopo = _zizmor_analizza(exe, copia, cfg, note)
    tutti_dopo = _zizmor_conti(dopo or [], copia.dir)
    out = []
    for rel, originale in originali.items():
        nuovo = copia.leggi(rel)
        if nuovo is None or _uguali(nuovo, originale):
            continue
        perche = _zizmor_perche(rel, trovati, tutti_prima, tutti_dopo, dopo is not None)
        if perche:
            note.append(tr("{rel}: correzioni di zizmor ({modo}) scartate: {perche}", rel=rel, modo=modo, perche=perche))
            continue
        etichette = [(riga or 0, f"zizmor/{ident}", f"zizmor {ident}: {titolo}", s)
                     for r, riga, ident, s, titolo in trovati if r == rel and s == sicura]
        out.append(Cambio(rel, nuovo, "zizmor", f"zizmor ({modo})", sicura, etichette))
    return out


def _zizmor_perche(rel: str, trovati: list[tuple], tutti_prima: Counter, tutti_dopo: Counter,
                   riverificata: bool) -> str | None:
    prima_file = Counter({i: n for (r, i), n in tutti_prima.items() if r == rel})
    dopo_file = Counter({i: n for (r, i), n in tutti_dopo.items() if r == rel})
    perche = _prova_conti(prima_file, dopo_file if riverificata else None, None)
    if perche is None and not any(dopo_file[i] < prima_file[i] for r, _n, i, _s, _t in trovati if r == rel):
        perche = tr("nessun problema sparisce")
    return perche


def _scava(d: dict, *chiavi: str) -> dict:
    """d[k1][k2]... con {} dove una chiave manca o vale None."""
    for k in chiavi:
        d = d.get(k) or {}
    return d


def _posizione_zizmor(x: dict, cartella: Path) -> tuple[str | None, int | None]:
    locs = x.get("locations") or []
    loc: dict = next((l for l in locs if _scava(l, "symbolic").get("kind") == "Primary"), locs[0] if locs else {})
    chiave = _scava(loc, "symbolic", "key", "Local")
    percorso = chiave.get("given_path") or chiave.get("verbatim_path") or chiave.get("prefix")
    riga = _scava(loc, "concrete", "location", "start_point").get("row")
    return _rel_zizmor(percorso, cartella) if percorso else None, riga + 1 if isinstance(riga, int) else None


def _rel_zizmor(percorso, cartella: Path) -> str:
    p = Path(str(percorso))
    p = p if p.is_absolute() else cartella / p
    try:
        return p.resolve().relative_to(cartella.resolve()).as_posix()
    except ValueError:
        return str(percorso).replace("\\", "/").removeprefix("./")


# ===================================================================== eslint
_JS = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts")


def _eslint(root: Path, ctx, cfg, note: list[str], untrusted: bool) -> list[Cambio]:
    """Con la configurazione del progetto (solo se fidato): le correzioni automatiche delle sue regole che trovano
    problemi (`--fix-type problem`), gia' riverificate da ESLint. Con le regole di difetti di TCV (nessuna ha una
    correzione automatica): i suggerimenti, come proposte, riverificati in una copia."""
    from tcv.tools.extra import ESLint

    strumento = ESLint()
    if not any(f.lower().endswith(_JS) for f in ctx.files) or not strumento.applicable(ctx)[0]:
        return []
    if getattr(strumento, "_propria", False) and not untrusted:
        return _eslint_del_progetto(root, ctx, cfg, note, strumento)
    return _eslint_regole_tcv(root, ctx, cfg, note)


def _eslint_del_progetto(root: Path, ctx, cfg, note: list[str], strumento) -> list[Cambio]:
    from tcv.runner import first_line, run

    exe = strumento.executable()
    if not exe:
        return []
    res = run([exe, "-f", "json", "--fix-dry-run", "--fix-type", "problem", "."], cwd=root, timeout=cfg.timeout)
    if res.timed_out or res.returncode not in (0, 1):
        note.append(tr("{chi}: correzioni non calcolate ({errore})", chi="eslint",
                       errore=first_line(res.stderr) or 'timeout'))
        return []
    return [c for f in _json(res.stdout, []) if (c := _eslint_corretto(root, ctx, f, note)) is not None]


def _eslint_corretto(root: Path, ctx, f: dict, note: list[str]) -> Cambio | None:
    """Il file come lo vuole `--fix-dry-run` (il campo `output`), se cambia e si legge ancora."""
    rel = ctx.rel(f.get("filePath"))
    nuovo = f.get("output")
    originale = _testo(root, rel) if rel else None
    if not rel or not isinstance(nuovo, str) or originale is None or _uguali(nuovo, originale):
        return None
    if any(m.get("fatal") for m in f.get("messages") or []):
        note.append(tr("{rel}: correzioni di eslint scartate: il file corretto non si legge", rel=rel))
        return None
    return Cambio(rel, nuovo, "eslint", tr("ESLint: correzione automatica di una regola del progetto che "
                                           "trova problemi (configurazione del progetto)"), True)


def _eslint_comando(exe: str, config, cfg) -> list[str]:
    from tcv.runner import safe_arg

    cmd = [exe, "-f", "json", "-c", str(config), "--no-warn-ignored"]
    for e in cfg.exclude:
        cmd += ["--ignore-pattern", safe_arg(e.rstrip("/") + ("/**" if e.endswith("/") else ""), "[scan].exclude")]
    return cmd


def _eslint_regole_tcv(root: Path, ctx, cfg, note: list[str]) -> list[Cambio]:
    from tcv.runner import which
    from tcv.tools.extra import TCV_ESLINT, _config_ts, _eslint_ts

    con_ts = _eslint_ts() if any(f.lower().endswith(_TS) for f in ctx.files) else None
    exe = con_ts or which("eslint")
    if not exe:
        return []
    # la configurazione per TypeScript si scrive in una cartella provvisoria: mai in quella degli strumenti,
    # condivisa dalle copie di TCV e magari in sola lettura (anche con --dry-run)
    with tempfile.TemporaryDirectory(prefix="tcv-eslint-") as lavoro:
        config = _config_ts(Path(lavoro)) if con_ts else TCV_ESLINT
        return _eslint_regole_tcv_con(root, ctx, cfg, note, _eslint_comando(exe, config, cfg))


def _eslint_regole_tcv_con(root: Path, ctx, cfg, note: list[str], cmd: list[str]) -> list[Cambio]:
    from tcv.runner import first_line, run
    res = run([*cmd, "."], cwd=root, timeout=cfg.timeout)
    if res.timed_out or res.returncode not in (0, 1):
        note.append(tr("{chi}: correzioni non calcolate ({errore})", chi="eslint",
                       errore=first_line(res.stderr) or 'timeout'))
        return []
    cambi = {c.rel: c for f in _json(res.stdout, []) if (c := _suggerimenti(root, ctx, f)) is not None}
    if not cambi:
        return []
    # la prova: le stesse regole sulla copia con i suggerimenti applicati
    prima = {rel: _conta_eslint(f) for f in _json(res.stdout, []) if (rel := ctx.rel(f.get("filePath"))) in cambi}
    dopo = _eslint_dopo(root, cmd, cambi, cfg)
    out = []
    for rel, c in cambi.items():
        perche = _eslint_perche(c, prima.get(rel, Counter()), dopo.get(rel))
        if perche:
            note.append(tr("{rel}: suggerimenti di eslint scartati: {perche}", rel=rel, perche=perche))
            continue
        out.append(c)
    return out


def _eslint_dopo(root: Path, cmd: list[str], cambi: dict[str, Cambio], cfg) -> dict[str, Counter]:
    """I problemi per file e regola che ESLint trova nella copia con i suggerimenti applicati."""
    from tcv.runner import run

    copia = Copia(root)
    try:
        _scrivi_tutti(copia, {rel: c.nuovo for rel, c in cambi.items()})
        dopo_res = run([*cmd, *cambi], cwd=copia.dir, timeout=cfg.timeout)
        dopo: dict[str, Counter] = {}
        for f in _json(dopo_res.stdout, []) if dopo_res.returncode in (0, 1) else []:
            conti = _conta_eslint(f)
            rel = _rel_in(copia.dir, Path(str(f.get("filePath"))))
            if rel is not None:
                dopo[rel] = conti
    finally:
        copia.chiudi()
    return dopo


def _eslint_perche(c: Cambio, prima: Counter, conti: Counter | None) -> str | None:
    perche = _prova_conti(prima, conti, None)
    corrette = {e[1].removeprefix("eslint/") for e in c.etichette}
    if perche is None and conti is not None and not any(conti[r] < prima[r] for r in corrette):
        perche = tr("nessun problema sparisce")
    return perche


def _rel_in(cartella: Path, p: Path) -> str | None:
    """Il percorso di `p` dentro `cartella` (con le /), o None se e' fuori."""
    try:
        return p.resolve().relative_to(cartella.resolve()).as_posix()
    except ValueError:
        return None


_TS = (".ts", ".tsx", ".mts", ".cts")


def _conta_eslint(f: dict) -> Counter:
    return Counter(m.get("ruleId") or "parse-error" for m in f.get("messages") or [])


def _suggerimenti(root: Path, ctx, f: dict) -> Cambio | None:
    """Il primo suggerimento di ogni problema di un file (ESLint li da' come posizioni nel testo, in unita' UTF-16,
    senza il BOM), applicati insieme; due che si sovrappongono: vale il primo."""
    rel = ctx.rel(f.get("filePath"))
    originale = _testo(root, rel) if rel else None
    if not rel or originale is None:
        return None
    bom = originale.startswith("\ufeff")
    dati = (originale[1:] if bom else originale).encode("utf-16-le")
    pezzi = [p for m in f.get("messages") or [] if (p := _pezzo_eslint(m, len(dati) // 2)) is not None]
    scelti = _senza_sovrapposti(pezzi)
    if not scelti:
        return None
    for a, b, testo, *_resto in reversed(scelti):
        dati = dati[:2 * a] + testo.encode("utf-16-le") + dati[2 * b:]
    try:
        nuovo = ("\ufeff" if bom else "") + dati.decode("utf-16-le")
    except UnicodeDecodeError:
        return None
    etichette = [(riga, f"eslint/{regola}", f"ESLint {regola}: {desc}", False) for _a, _b, _t, riga, regola, desc in scelti]
    return Cambio(rel, nuovo, "eslint", tr("ESLint: suggerimento"), False, etichette)


def _senza_sovrapposti(pezzi: list[tuple]) -> list[tuple]:
    """I pezzi (inizio, fine, ...) in ordine; uno che si sovrappone al precedente scelto si lascia."""
    scelti: list[tuple] = []
    for p in sorted(pezzi):
        if not scelti or p[0] >= scelti[-1][1]:
            scelti.append(p)
    return scelti


def _pezzo_eslint(m: dict, lunghezza: int) -> tuple[int, int, str, int, str, str] | None:
    """(inizio, fine, testo, riga, regola, descrizione) del primo suggerimento di un problema, se ha una regola e
    un intervallo dentro il testo (lungo `lunghezza` unita' UTF-16)."""
    s = (m.get("suggestions") or [None])[0]
    intervallo = ((s or {}).get("fix") or {}).get("range")
    if not m.get("ruleId") or not isinstance(intervallo, list) or len(intervallo) != 2:
        return None
    a, b = int(intervallo[0]), int(intervallo[1])
    if not 0 <= a <= b <= lunghezza:
        return None
    return (a, b, str(s["fix"].get("text") or ""), int(m.get("line") or 0), str(m["ruleId"]),
            str(s.get("desc") or m.get("message") or ""))


# ===================================================================== shellcheck
_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def applica_diff(testo: str, diff: str) -> str | None:
    """Il testo con un diff unificato di un solo file applicato, o None se il diff non combacia."""
    righe = testo.replace("\r\n", "\n").split("\n")
    out: list[str] = []
    i = 0  # prossima riga di `righe` da copiare
    corpo = diff.replace("\r\n", "\n").split("\n")
    k = 0
    while k < len(corpo):
        m = _HUNK.match(corpo[k])
        k += 1
        if not m:
            continue
        inizio = int(m.group(1)) - (0 if m.group(2) == "0" else 1)
        if inizio < i:
            return None
        out += righe[i:inizio]
        i = inizio
        while k < len(corpo) and not corpo[k].startswith("@@"):
            r = corpo[k]
            k += 1
            if not r or r.startswith("\\"):  # riga vuota (shellcheck ne mette una in fondo) o "\ No newline"
                continue
            segno, resto = r[:1], r[1:]
            if segno in (" ", "-"):
                if i >= len(righe) or righe[i] != resto:
                    return None
                i += 1
                if segno == " ":
                    out.append(resto)
            elif segno == "+":
                out.append(resto)
    return "\n".join(out + righe[i:])


def _shellcheck(root: Path, ctx, cfg, note: list[str]) -> list[Cambio]:
    from tcv.runner import run
    from tcv.tools.extra import ShellCheck

    exe = _eseguibile("shellcheck")
    file = ShellCheck()._targets(ctx) if exe else []
    if not exe or not file:
        return []
    res = run([exe, "-f", "json1", *file], cwd=root, timeout=cfg.timeout)
    da_correggere: dict[tuple[str, int], str] = {}
    prima: dict[str, Counter] = {}
    for c in _commenti_shellcheck(res.stdout):
        rel = ctx.rel(c.get("file"))
        if not rel:
            continue
        prima.setdefault(rel, Counter())[f"SC{c.get('code')}"] += 1
        if c.get("fix"):
            da_correggere.setdefault((rel, int(c.get("code") or 0)), str(c.get("message") or ""))
    out = []
    copia = Copia(root)
    try:
        for (rel, codice), messaggio in sorted(da_correggere.items()):
            cambio = _shellcheck_regola(root, copia, exe, rel, codice, messaggio, prima, note)
            if cambio is not None:
                out.append(cambio)
    finally:
        copia.chiudi()
    return out


def _commenti_shellcheck(stdout: str) -> list:
    dati = _json(stdout, {})
    return dati.get("comments", []) if isinstance(dati, dict) else []


def _shellcheck_regola(root: Path, copia: Copia, exe: str, rel: str, codice: int, messaggio: str,
                       prima: dict[str, Counter], note: list[str]) -> Cambio | None:
    """La correzione di un controllo in un file, dal diff di shellcheck, se combacia e passa la riverifica."""
    from tcv.runner import run

    originale = _testo(root, rel)
    if originale is None:
        return None
    copia.configurazioni(rel, (".shellcheckrc", "shellcheckrc"))  # i controlli spenti dal progetto
    copia.scrivi(rel, originale)
    diff = run([exe, "-f", "diff", f"--include=SC{codice}", rel], cwd=copia.dir, timeout=120).stdout
    nuovo = applica_diff(originale, diff) if diff.strip() else None
    if nuovo is None or _uguali(nuovo, originale):
        if diff.strip():
            note.append(tr("{rel}: correzione di shellcheck SC{codice} non applicabile (diff che non combacia)",
                           rel=rel, codice=codice))
        return None
    copia.scrivi(rel, nuovo)
    dopo = Counter(f"SC{c.get('code')}" for c in _commenti_shellcheck(
        run([exe, "-f", "json1", rel], cwd=copia.dir, timeout=120).stdout))
    perche = _prova_conti(prima.get(rel, Counter()), dopo, f"SC{codice}")
    if perche:
        note.append(tr("{rel}: correzione di {strumento} {codice} scartata: {perche}", rel=rel, strumento="shellcheck",
                       codice=f"SC{codice}", perche=perche))
        return None
    return Cambio(rel, nuovo, f"shellcheck/SC{codice}", f"shellcheck SC{codice}: {messaggio}", False)


# ===================================================================== PSScriptAnalyzer
_PS = (".ps1", ".psm1")


def _psscriptanalyzer(root: Path, ctx, cfg, note: list[str], chiesto: bool = False) -> list[Cambio]:
    from tcv.runner import first_line, run
    from tcv.tools.powershell import _host

    modulo, host = _eseguibile("psscriptanalyzer"), _host()
    file = [f for f in ctx.files if f.lower().endswith(_PS)]
    if not modulo or not host or not file:
        return []
    file = _ps_da_analizzare(root, file, chiesto)
    if not file:
        return []
    originali = {rel: t for rel in file if (t := _testo(root, rel)) is not None}
    copia = Copia(root)
    try:
        _scrivi_tutti(copia, originali)
        res = run([host, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
                   _ps_script(modulo, copia.dir)], cwd=copia.dir, timeout=cfg.timeout)
        if res.timed_out or res.returncode != 0:
            note.append(tr("{chi}: correzioni non calcolate ({errore})", chi="psscriptanalyzer",
                           errore=first_line(res.stderr) or 'timeout'))
            return []
        return _ps_cambi(copia, originali, _json(res.stdout, {}), note)
    finally:
        copia.chiudi()


def _ps_da_analizzare(root: Path, file: list[str], chiesto: bool) -> list[str]:
    """Solo i file dove l'ultima scansione ha trovato qualcosa di PSScriptAnalyzer (analizzarli tutti e' lento:
    47 secondi per i 139 script di THE PC); tutti solo se chiesto per nome e senza una scansione."""
    from tcv.correzioni import segnalati

    report = segnalati(root)
    if report or not chiesto:
        return [f for f in file if any(r.get("tool") == "psscriptanalyzer" for r in report.get(f, []))]
    return file


def _ps_virgolette(s) -> str:
    return "'" + str(s).replace("'", "''") + "'"


def _ps_script(modulo: str, cartella: Path) -> str:
    """Lo script PowerShell: i problemi prima, -Fix, i problemi dopo, in JSON."""
    from tcv.tools.powershell import _STILE

    escludi = ",".join(_STILE)
    return (f"Import-Module {_ps_virgolette(modulo)} -ErrorAction Stop; $c = {_ps_virgolette(cartella)}; "
            f"$prima = @(Invoke-ScriptAnalyzer -Path $c -Recurse -ExcludeRule {escludi}); "
            f"$null = Invoke-ScriptAnalyzer -Path $c -Recurse -Fix -ExcludeRule {escludi}; "
            f"$dopo = @(Invoke-ScriptAnalyzer -Path $c -Recurse -ExcludeRule {escludi}); "
            "@{prima = @($prima | Select-Object RuleName, ScriptPath, Line, Message, "
            "@{n='Correggibile'; e={[bool]$_.SuggestedCorrections}}); "
            "dopo = @($dopo | Select-Object RuleName, ScriptPath, Line)} | ConvertTo-Json -Depth 4 -Compress")


def _ps_cambi(copia: Copia, originali: dict[str, str], dati: dict, note: list[str]) -> list[Cambio]:
    prima = [x for x in dati.get("prima") or [] if isinstance(x, dict)]
    dopo = [x for x in dati.get("dopo") or [] if isinstance(x, dict)]
    out = []
    for rel, originale in originali.items():
        nuovo = copia.leggi(rel)
        if nuovo is None or _uguali(nuovo, originale):
            continue
        cambio = _ps_cambio(copia.dir, rel, nuovo, prima, dopo, note)
        if cambio is not None:
            out.append(cambio)
    return out


def _ps_rel(cartella: Path, x: dict) -> str:
    return _rel_in(cartella, Path(str(x.get("ScriptPath")))) or ""


def _ps_cambio(cartella: Path, rel: str, nuovo: str, prima: list[dict], dopo: list[dict],
               note: list[str]) -> Cambio | None:
    """Il file corretto da PSScriptAnalyzer, se nessun problema cresce e almeno uno di quelli correggibili cala."""
    conti_prima = Counter(x.get("RuleName") for x in prima if _ps_rel(cartella, x) == rel)
    conti_dopo = Counter(x.get("RuleName") for x in dopo if _ps_rel(cartella, x) == rel)
    corrette = [x for x in prima if _ps_rel(cartella, x) == rel and x.get("Correggibile")]
    perche = _prova_conti(conti_prima, conti_dopo, None)
    if perche is None and not any(conti_dopo[x.get("RuleName")] < conti_prima[x.get("RuleName")] for x in corrette):
        perche = tr("nessun problema sparisce")
    if perche:
        note.append(tr("{rel}: correzioni di PSScriptAnalyzer scartate: {perche}", rel=rel, perche=perche))
        return None
    etichette = [(int(x.get("Line") or 0), f"psscriptanalyzer/{x.get('RuleName')}",
                  f"PSScriptAnalyzer {x.get('RuleName')}: {' '.join(str(x.get('Message') or '').split())[:200]}",
                  False) for x in corrette]
    return Cambio(rel, nuovo, "psscriptanalyzer", tr("PSScriptAnalyzer: correzione suggerita"), False, etichette)


# ===================================================================== Opengrep
def _opengrep(root: Path, ctx, cfg, note: list[str]) -> list[Cambio]:
    """Le regole con il campo `fix` (quelle del registro, o del progetto): Opengrep dice nel JSON il testo che
    sostituisce il pezzo trovato. Una scansione in piu', con le stesse regole di quella di TCV."""
    from tcv.tools.semgrep import BUNDLED_RULES, DEFAULT_CONFIG, Opengrep

    exe = _eseguibile("opengrep")
    if not exe:
        return []
    strumento = Opengrep()
    cartella = Path(tempfile.mkdtemp(prefix="tcv-opengrep-"))
    try:
        configurazioni = (cfg.semgrep_config or DEFAULT_CONFIG) + (
            [str(BUNDLED_RULES)] if cfg.bundled_rules and BUNDLED_RULES.is_dir() else [])
        try:
            dati = _opengrep_json(strumento, exe, ctx, cfg, cartella, configurazioni)
        except Exception as exc:  # noqa: BLE001 - una scansione che non riesce non deve fermare tcv fix
            note.append(tr("{chi}: correzioni non calcolate ({errore})", chi="opengrep", errore=exc))
            return []
    finally:
        shutil.rmtree(cartella, ignore_errors=True)
    return cambi_opengrep(root, ctx, dati, note)


def _opengrep_json(strumento, exe, ctx, cfg, cartella: Path, configurazioni: list[str]) -> dict:
    """Il JSON di Opengrep (si puo' sostituire nei collaudi)."""
    from tcv.context import DEFAULT_EXCLUDED_DIRS
    from tcv.runner import first_line, run, safe_arg

    uscita = cartella / "opengrep.json"
    cmd = [exe, "scan", "--json", "--output", str(uscita), "--quiet", "--disable-version-check"]
    cmd += [] if strumento.is_opengrep(exe) else ["--metrics=off"]
    for c in configurazioni:
        cmd += ["--config", safe_arg(c, "[semgrep].config")]
    for e in sorted(DEFAULT_EXCLUDED_DIRS) + cfg.exclude:
        cmd += ["--exclude", e.rstrip("/")]
    res = run([*cmd, "."], cwd=ctx.root, timeout=cfg.timeout, env={"PYTHONUTF8": "1"})
    if res.timed_out or res.returncode not in (0, 1) or not uscita.exists():
        raise RuntimeError(first_line(res.stderr) or "timeout")
    return _json(uscita.read_text(encoding="utf-8", errors="replace"), {})


def cambi_opengrep(root: Path, ctx, dati: dict, note: list[str]) -> list[Cambio]:
    """Dal JSON di Opengrep, un Cambio per regola e file: il pezzo trovato (posizioni in byte) diventa il testo
    del campo `fix`. Pezzi sovrapposti della stessa regola: vale il primo."""
    per: dict[tuple[str, str], list[dict]] = {}
    for r in (dati or {}).get("results") or []:
        fix = (r.get("extra") or {}).get("fix")
        rel = ctx.rel(r.get("path"))
        if not isinstance(fix, str) or not rel:
            continue
        per.setdefault((rel, str(r.get("check_id") or "?")), []).append(r)
    out = []
    for (rel, regola), trovati in sorted(per.items()):
        cambio = _opengrep_cambio(root, rel, regola, trovati, note)
        if cambio is not None:
            out.append(cambio)
    return out


def _offset(r: dict, chiave: str, vuoto: int) -> int:
    valore = (r.get(chiave) or {}).get("offset")
    return int(valore) if isinstance(valore, int) else vuoto  # 0 e' un inizio valido, non "manca"


def _opengrep_cambio(root: Path, rel: str, regola: str, trovati: list[dict], note: list[str]) -> Cambio | None:
    originale = _testo(root, rel)
    if originale is None:
        return None
    dati_b = originale.encode("utf-8")
    cambi: list[tuple[int, int, bytes]] = []
    for r in sorted(trovati, key=lambda r: _offset(r, "start", 0)):
        a, b = _offset(r, "start", -1), _offset(r, "end", -1)
        if not 0 <= a <= b <= len(dati_b) or (cambi and a < cambi[-1][1]):
            continue
        cambi.append((a, b, r["extra"]["fix"].encode("utf-8")))
    for a, b, nuovo_pezzo in reversed(cambi):
        dati_b = dati_b[:a] + nuovo_pezzo + dati_b[b:]
    try:
        nuovo = dati_b.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if _uguali(nuovo, originale):
        return None
    perche = _prova_python(rel, nuovo)
    if perche:
        note.append(tr("{rel}: correzione di {strumento} {codice} scartata: {perche}", rel=rel, strumento="opengrep",
                       codice=regola, perche=perche))
        return None
    corto = regola.rsplit(".", 1)[-1]
    messaggio = " ".join(str((trovati[0].get("extra") or {}).get("message") or "").split())[:200]
    return Cambio(rel, nuovo, f"opengrep/{corto}", f"opengrep {corto}: {messaggio}", False)


# ===================================================================== clippy
def _clippy(root: Path, ctx, cfg, note: list[str]) -> list[Cambio]:
    """`cargo clippy --fix` in una copia del progetto, con le stesse regole della scansione di TCV: clippy applica
    solo i suggerimenti che dice applicabili a macchina, e il compilatore li riverifica. Restano solo i pezzi
    cambiati dove clippy ha segnalato qualcosa (non le correzioni dei soli avvisi del compilatore). Compila il
    progetto: build.rs e macro girano."""
    from tcv.tools.clippy import top_level_manifests

    exe = _eseguibile("clippy")
    if not exe or not ctx.cargo_manifests:
        return []
    copia = Copia(root, intera=True)
    out = []
    try:
        leggi = lambda rel: (root / rel).read_text(encoding="utf-8", errors="replace")
        etichette: dict[str, list[tuple[int, str, str, bool]]] = {}
        for manifest in top_level_manifests(ctx.cargo_manifests, leggi):
            _clippy_manifest(exe, copia, manifest, cfg, note, etichette)
        for rel, quali in sorted(etichette.items()):
            originale, nuovo = _testo(root, rel), copia.leggi(rel)
            if originale is None or nuovo is None or _uguali(nuovo, originale):
                continue
            out.append(Cambio(rel, nuovo, "clippy", tr("clippy: correzione applicabile a macchina"), True, quali,
                              solo_etichettate=True))
    finally:
        copia.chiudi()
    return out


def _clippy_manifest(exe: str, copia: Copia, manifest: str, cfg, note: list[str],
                     etichette: dict[str, list[tuple[int, str, str, bool]]]) -> None:
    """clippy e poi `clippy --fix` su un manifest della copia; aggiunge a `etichette` i suggerimenti rimasti."""
    from tcv.runner import run
    from tcv.tools.clippy import CRASH_ARGS

    cartella = copia.percorso(manifest).parent
    comune = ["--manifest-path", str(copia.percorso(manifest)), "--target-dir", str(copia.dir / ".tcv-target")]
    res = run([exe, "clippy", "--message-format=json", "--quiet", *comune, "--", *CRASH_ARGS],
              cwd=copia.dir, timeout=cfg.timeout)
    trovate = suggerimenti_clippy(res.stdout, cartella, copia.dir)
    if not trovate:
        return  # niente da correggere qui: non serve il secondo giro
    spente = _clippy_giri(exe, copia, manifest, cartella, comune, trovate, cfg, note)
    for rel, riga, codice, testo in trovate:
        if codice not in spente:
            etichette.setdefault(rel, []).append((riga, f"clippy/{codice.removeprefix('clippy::')}",
                                                  f"clippy {codice.removeprefix('clippy::')}: {testo}", True))


def _clippy_giri(exe: str, copia: Copia, manifest: str, cartella: Path, comune: list[str],
                 trovate: list[tuple[str, int, str, str]], cfg, note: list[str]) -> list[str]:
    """`clippy --fix` fino a tre volte: quando cargo toglie le correzioni perche' non compilano, si riprova senza
    quelle della regola colpevole. Le regole spente."""
    from tcv.runner import first_line, run
    from tcv.tools.clippy import CRASH_ARGS

    spente: list[str] = []
    for _giro in range(3):
        _tocca(cartella)  # dopo il primo giro il crate risulta gia' controllato: --fix non rifarebbe nulla
        # senza --quiet: con --quiet cargo non dice che ha tolto le correzioni perche' non compilavano
        res = run([exe, "clippy", "--fix", "--allow-no-vcs", "--allow-dirty", "--allow-staged",
                   *comune, "--", *CRASH_ARGS, *(a for lint in spente for a in ("-A", lint))],
                  cwd=copia.dir, timeout=cfg.timeout)
        if res.timed_out or res.returncode != 0:
            note.append(tr("{chi}: correzioni non calcolate ({errore})", chi=f"clippy: {manifest}",
                           errore=first_line(res.stderr) or 'timeout'))
            break
        rotto = clippy_rotto(res.stderr)
        if rotto is None:
            break
        # cargo ha tolto tutte le correzioni del crate: si riprova senza quelle della regola colpevole
        colpevoli = _clippy_colpevoli(trovate, spente, rotto)
        note.append(tr("clippy: {manifest}: le correzioni di {colpevoli} non compilano ({file}:{riga})",
                       manifest=manifest, colpevoli=', '.join(colpevoli) or 'clippy', file=rotto[0], riga=rotto[1])
                    + (tr(", riprovo senza") if colpevoli else tr(", nessuna applicata")))
        if not colpevoli:
            break
        spente += colpevoli
    return spente


def _clippy_colpevoli(trovate: list[tuple[str, int, str, str]], spente: list[str], rotto: tuple[str, int]) -> list[str]:
    """Le regole ancora accese del file dell'errore: quelle della sua riga, se no quelle vicine, se no tutte."""
    nel_file = [c for r, n, c, _t in trovate if c not in spente and (r == rotto[0] or r.endswith("/" + rotto[0]))]
    esatte = {c for r, n, c, _t in trovate if c in nel_file and n == rotto[1]}
    vicine = esatte or {c for r, n, c, _t in trovate if c in nel_file and abs(n - rotto[1]) <= 2}
    return sorted(vicine or set(nel_file))


def _tocca(cartella: Path) -> None:
    """I sorgenti Rust della copia con la data di adesso (non build.rs, che rifarebbe il codice generato)."""
    for dove, dirs, files in os.walk(cartella):
        dirs[:] = [d for d in dirs if d not in (".tcv-target", "target")]
        for nome in files:
            if nome.endswith(".rs") and nome != "build.rs":
                os.utime(os.path.join(dove, nome))


_ROTTO = re.compile(r"-->\s*(\S+?):(\d+):\d+")


def clippy_rotto(stderr: str) -> tuple[str, int] | None:
    """(file, riga) dell'errore di compilazione per cui cargo ha tolto le correzioni di clippy, o None."""
    inizio = stderr.find("errors present after applying fixes")
    if inizio < 0:
        return None
    m = _ROTTO.search(stderr, inizio)
    return (m.group(1).replace("\\", "/").removeprefix("./"), int(m.group(2))) if m else ("?", 0)


def suggerimenti_clippy(stdout: str, cartella: Path, base: Path) -> list[tuple[str, int, str, str]]:
    """(file rispetto a `base`, riga, regola, messaggio) dei messaggi di clippy con un suggerimento applicabile a
    macchina, dal JSON di `cargo clippy --message-format=json` lanciato nella cartella del manifest."""
    out = []
    for riga in stdout.splitlines():
        letto = _messaggio_clippy(riga)
        if letto is None:
            continue
        m, codice = letto
        spans = [s for figlio in m.get("children") or [] for s in figlio.get("spans") or []] + list(m.get("spans") or [])
        for s in spans:
            if s.get("suggestion_applicability") != "MachineApplicable":
                continue
            p = Path(str(s.get("file_name") or ""))
            rel = _rel_in(base, p if p.is_absolute() else cartella / p)
            if rel is None:
                continue  # un crate esterno o codice generato
            out.append((rel, int(s.get("line_start") or 0), codice, str(m.get("message") or "")))
    return out


def _messaggio_clippy(riga: str) -> tuple[dict, str] | None:
    """(messaggio, regola) di una riga del JSON di cargo, se e' un messaggio di clippy."""
    if not riga.startswith("{"):
        return None
    try:
        msg = json.loads(riga)
    except ValueError:
        return None
    m = msg.get("message") or {} if isinstance(msg, dict) else {}
    codice = str((m.get("code") or {}).get("code") or "")
    if msg.get("reason") != "compiler-message" or not codice.startswith("clippy::"):
        return None
    return m, codice


# ===================================================================== tutte insieme
def _correzioni(root: Path, cambi: list[Cambio], Correzione) -> list:
    """Un Cambio diventa una correzione per pezzo cambiato, con la regola del problema che sta nel pezzo. I pezzi
    di righe con `tcv: ignore` si lasciano; un pezzo di una correzione non sicura uguale a uno sicuro si toglie."""
    from tcv.correzioni import da_testi

    out = []
    sicuri: set[tuple[str, int, str, str]] = set()
    for c in sorted(cambi, key=lambda c: not c.sicura):
        originale = _testo(root, c.rel)
        if originale is None:
            continue
        for p in da_testi(c.rel, originale, _stesso_bom(originale, c.nuovo), c.regola, c.motivo, sicura=c.sicura):
            if _pezzo_tenuto(p, c, sicuri):
                out.append(p)
    return out


def _stesso_bom(originale: str, nuovo: str) -> str:
    """Il BOM resta com'era: PSScriptAnalyzer lo aggiunge a ogni file che corregge."""
    if not originale.startswith("\ufeff"):
        return nuovo.removeprefix("\ufeff")
    return nuovo if nuovo.startswith("\ufeff") else "\ufeff" + nuovo


def _pezzo_tenuto(p, c: Cambio, sicuri: set[tuple[str, int, str, str]]) -> bool:
    """Se il pezzo `p` del Cambio `c` resta (e con quale regola: la cambia in `p`); segna in `sicuri` i sicuri."""
    if p.riga and any(_IGNORATA.search(r) for r in p.prima.split("\n")):
        return False
    chiave = (p.file, p.riga, p.prima, p.dopo)
    if not c.sicura and chiave in sicuri:
        return False
    if not _etichetta(p, c) or p.regola in _GIA_DI_TCV:
        return False
    if c.sicura:
        sicuri.add(chiave)
    return True


def _etichetta(p, c: Cambio) -> bool:
    """Da' al pezzo regola, motivo e sicurezza del problema che ci sta dentro (o del piu' vicino: una riga
    aggiunta sotto); False se il pezzo si lascia perche' il Cambio vuole solo i pezzi con un problema."""
    fine = p.riga + max(p.righe, 1) - 1
    etichetta = next((e for e in c.etichette if p.riga <= e[0] <= fine), None)
    if etichetta is None and c.solo_etichettate:
        return False
    if etichetta is None and c.etichette:
        etichetta = min(c.etichette, key=lambda e: min(abs(e[0] - p.riga), abs(e[0] - fine)))
    if etichetta is not None:
        p.regola, p.motivo, p.sicura = etichetta[1], etichetta[2], etichetta[3] and c.sicura
    return True


_SEMPLICI: dict[str, Callable[[Path, Any, Any, list[str]], list[Cambio]]] = {
    "ruff": _ruff, "zizmor": _zizmor, "shellcheck": _shellcheck, "opengrep": _opengrep, "clippy": _clippy}


def proponi(root: Path, ctx, Correzione, note: list[str], vuole, chieste: set[str] | None,
            untrusted: bool = False) -> list:
    """Le correzioni degli strumenti installati che `vuole`. clippy solo se in `chieste`."""
    from tcv.config import load_config

    try:
        cfg = load_config(root, untrusted=untrusted)
    except (OSError, ValueError) as exc:
        note.append(tr("correzioni degli strumenti: impostazioni non lette ({exc})", exc=exc))
        return []
    cambi: list[Cambio] = []
    for nome in REGOLE:
        if not vuole(nome) or (nome in SOLO_SU_RICHIESTA and nome not in (chieste or set())):
            continue
        if untrusted and nome in ESEGUONO_IL_PROGETTO:
            note.append(tr("{nome}: correzioni non calcolate, progetto non fidato (compila ed esegue il suo codice)",
                           nome=nome))
            continue
        try:
            if nome == "eslint":
                cambi += _eslint(root, ctx, cfg, note, untrusted)
            elif nome == "psscriptanalyzer":
                cambi += _psscriptanalyzer(root, ctx, cfg, note, nome in (chieste or set()))
            else:
                cambi += _SEMPLICI[nome](root, ctx, cfg, note)
        except (OSError, ValueError) as exc:
            note.append(tr("{chi}: correzioni non calcolate ({errore})", chi=nome, errore=exc))
    return _correzioni(root, cambi, Correzione)
