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
    from tcv.runner import first_line, run
    from tcv.tools import ruff as R

    exe = _eseguibile("ruff")
    if not exe or not ctx.has_language("python"):
        return []
    base = [exe, "check", ".", "--output-format", "json", "--no-cache", "--exit-zero"]
    for e in cfg.exclude:
        base += ["--extend-exclude", e.rstrip("/")]
    anteprima = set(R.PREVIEW.split(","))
    # (file, regola) -> applicabilita' viste, messaggio
    da_correggere: dict[tuple[str, str], tuple[set[str], str]] = {}
    for scelte, con_anteprima in ((R.SELECT, False), (R.PREVIEW, True)):
        res = run([*base, *(["--preview"] if con_anteprima else []), "--select", scelte], cwd=root, timeout=600)
        if res.timed_out or res.returncode != 0:
            if not con_anteprima:
                note.append(f"ruff: correzioni non calcolate ({first_line(res.stderr) or 'timeout'})")
                return []
            continue
        for d in _json(res.stdout, []):
            fix, codice, rel = d.get("fix"), d.get("code"), ctx.rel(d.get("filename"))
            if not fix or not codice or not rel:
                continue
            applicabilita = str(fix.get("applicability") or "")
            if applicabilita not in ("safe", "unsafe") or (applicabilita == "unsafe" and codice in RUFF_ESCLUSE):
                continue
            visti, _m = da_correggere.setdefault((rel, codice), (set(), str(fix.get("message") or d.get("message"))))
            visti.add(applicabilita)
    if not da_correggere:
        return []
    out: list[Cambio] = []
    copia = Copia(root)
    try:
        contati: dict[tuple[str, bool], Counter] = {}

        def conta(rel: str, testo: str, con_anteprima: bool) -> Counter | None:
            copia.scrivi(rel, testo)
            res = run([exe, "check", rel, "--output-format", "json", "--no-cache", "--exit-zero",
                       *(["--preview"] if con_anteprima else []),
                       "--select", R.PREVIEW if con_anteprima else R.SELECT], cwd=copia.dir, timeout=120)
            if res.timed_out or res.returncode != 0:
                return None
            return Counter(d.get("code") for d in _json(res.stdout, []))

        for (rel, codice), (visti, messaggio) in sorted(da_correggere.items()):
            originale = _testo(root, rel)
            if originale is None:
                continue
            copia.configurazioni(rel, _CONFIG_RUFF)
            con_anteprima = codice in anteprima
            if (rel, con_anteprima) not in contati:
                prima = conta(rel, originale, con_anteprima)
                if prima is None:
                    continue
                contati[(rel, con_anteprima)] = prima
            prima = contati[(rel, con_anteprima)]
            spiega = R._spiegazione(codice)
            motivo = f"ruff {codice}: {messaggio}" + (f" ({spiega})" if spiega else "")
            for sicura in (True, False):
                if (sicura and "safe" not in visti) or (not sicura and "unsafe" not in visti):
                    continue
                copia.scrivi(rel, originale)
                res = run([exe, "check", rel, "--select", codice, "--fix-only", "--no-cache", "--exit-zero", "--quiet",
                           *(["--preview"] if con_anteprima else []), *([] if sicura else ["--unsafe-fixes"])],
                          cwd=copia.dir, timeout=120)
                nuovo = copia.leggi(rel)
                if res.returncode != 0 or nuovo is None or _uguali(nuovo, originale):
                    continue
                perche = _prova_python(rel, nuovo) or _prova_conti(prima, conta(rel, nuovo, con_anteprima), codice)
                if perche:
                    note.append(f"{rel}: correzione di ruff {codice} scartata: {perche}")
                    continue
                out.append(Cambio(rel, nuovo, f"ruff/{codice}", motivo, sicura))
    finally:
        copia.chiudi()
    return out


def _prova_python(rel: str, testo: str) -> str | None:
    if not rel.endswith((".py", ".pyw")):
        return None
    try:
        ast.parse(testo.removeprefix("\ufeff"))  # il BOM in cima Python lo accetta, ast.parse no
    except (SyntaxError, ValueError) as exc:
        return f"il file non si legge piu' ({exc.__class__.__name__})"
    return None


def _prova_conti(prima: Counter, dopo: Counter | None, regola: str | None) -> str | None:
    """Il motivo per cui la copia corretta non passa la riverifica, o None: la regola corretta deve calare e
    nessun'altra crescere."""
    if dopo is None:
        return "lo strumento non riverifica la copia"
    cresciute = sorted(f"{r} ({prima[r]} -> {n})" for r, n in dopo.items() if n > prima[r])
    if cresciute:
        return "compaiono problemi nuovi: " + ", ".join(cresciute)
    if regola is not None and dopo[regola] >= prima[regola]:
        return f"{regola} resta ({prima[regola]} -> {dopo[regola]})"
    return None


# ===================================================================== zizmor
def _zizmor(root: Path, ctx, cfg, note: list[str]) -> list[Cambio]:
    from tcv.runner import first_line, run
    from tcv.tools.zizmor import _workflow

    exe = _eseguibile("zizmor")
    file = [f for f in ctx.files if _workflow(f)]
    if not exe or not file:
        return []
    originali = {rel: t for rel in file if (t := _testo(root, rel)) is not None}
    copia = Copia(root)
    out: list[Cambio] = []
    try:
        def scrivi_originali():
            for rel, t in originali.items():
                copia.scrivi(rel, t)

        def analizza() -> list[dict] | None:
            res = run([exe, "--format", "json", "--no-exit-codes", "--no-progress", "--offline", "."], cwd=copia.dir,
                      timeout=min(cfg.timeout, 600))
            if res.timed_out or not res.stdout.strip().startswith("["):
                note.append(f"zizmor: correzioni non calcolate ({first_line(res.stderr) or 'timeout'})")
                return None
            return _json(res.stdout, [])

        for nome in ("zizmor.yml", ".github/zizmor.yml"):  # la configurazione di zizmor del progetto
            if (root / nome).is_file() and (t := _testo(root, nome)) is not None:
                copia.scrivi(nome, t)
        scrivi_originali()
        prima = analizza()
        if prima is None:
            return []
        trovati = []  # (file, riga, ident, sicura, titolo)
        for x in prima:
            if x.get("ignored"):
                continue
            rel, riga = _posizione_zizmor(x, copia.dir)
            for fx in x.get("fixes") or []:
                trovati.append((rel, riga, str(x.get("ident")), fx.get("disposition") == "safe",
                                str(fx.get("title") or x.get("desc") or "")))
        conti_prima = Counter((r, i) for r, _n, i, _s, _t in trovati)
        tutti_prima = Counter((_posizione_zizmor(x, copia.dir)[0], str(x.get("ident"))) for x in prima
                              if not x.get("ignored"))
        for sicura, modo in ((True, "safe"), (False, "unsafe-only")):
            quali = [t for t in trovati if t[3] == sicura and t[2] not in ZIZMOR_GIA_DI_TCV]
            if not quali:
                continue
            scrivi_originali()
            res = run([exe, "--offline", "--no-progress", "--no-exit-codes", f"--fix={modo}", "."], cwd=copia.dir,
                      timeout=min(cfg.timeout, 600))
            if res.timed_out:
                note.append("zizmor: correzioni non finite in tempo")
                continue
            dopo = analizza()
            tutti_dopo = Counter((_posizione_zizmor(x, copia.dir)[0], str(x.get("ident"))) for x in dopo or []
                                 if not x.get("ignored"))
            for rel, originale in originali.items():
                nuovo = copia.leggi(rel)
                if nuovo is None or _uguali(nuovo, originale):
                    continue
                prima_file = Counter({i: n for (r, i), n in tutti_prima.items() if r == rel})
                dopo_file = Counter({i: n for (r, i), n in tutti_dopo.items() if r == rel})
                perche = _prova_conti(prima_file, dopo_file if dopo is not None else None, None)
                if perche is None and not any(dopo_file[i] < prima_file[i] for (r, i) in conti_prima if r == rel):
                    perche = "nessun problema sparisce"
                if perche:
                    note.append(f"{rel}: correzioni di zizmor ({modo}) scartate: {perche}")
                    continue
                etichette = [(riga or 0, f"zizmor/{ident}", f"zizmor {ident}: {titolo}", s)
                             for r, riga, ident, s, titolo in trovati if r == rel and s == sicura]
                out.append(Cambio(rel, nuovo, "zizmor", f"zizmor ({modo})", sicura, etichette))
    finally:
        copia.chiudi()
    return out


def _posizione_zizmor(x: dict, cartella: Path) -> tuple[str | None, int | None]:
    locs = x.get("locations") or []
    loc: dict = next((l for l in locs if (l.get("symbolic") or {}).get("kind") == "Primary"), locs[0] if locs else {})
    chiave = ((loc.get("symbolic") or {}).get("key") or {}).get("Local") or {}
    percorso = chiave.get("given_path") or chiave.get("verbatim_path") or chiave.get("prefix")
    riga = (((loc.get("concrete") or {}).get("location") or {}).get("start_point") or {}).get("row")
    rel = None
    if percorso:
        p = Path(str(percorso))
        p = p if p.is_absolute() else cartella / p
        try:
            rel = p.resolve().relative_to(cartella.resolve()).as_posix()
        except ValueError:
            rel = str(percorso).replace("\\", "/").removeprefix("./")
    return rel, riga + 1 if isinstance(riga, int) else None


# ===================================================================== eslint
_JS = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts")


def _eslint(root: Path, ctx, cfg, note: list[str], untrusted: bool) -> list[Cambio]:
    """Con la configurazione del progetto (solo se fidato): le correzioni automatiche delle sue regole che trovano
    problemi (`--fix-type problem`), gia' riverificate da ESLint. Con le regole di difetti di TCV (nessuna ha una
    correzione automatica): i suggerimenti, come proposte, riverificati in una copia."""
    from tcv.runner import first_line, run, safe_arg, which
    from tcv.tools.extra import TCV_ESLINT, ESLint, _eslint_ts

    strumento = ESLint()
    if not any(f.lower().endswith(_JS) for f in ctx.files) or not strumento.applicable(ctx)[0]:
        return []
    if getattr(strumento, "_propria", False) and not untrusted:
        exe = strumento.executable()
        if not exe:
            return []
        res = run([exe, "-f", "json", "--fix-dry-run", "--fix-type", "problem", "."], cwd=root, timeout=cfg.timeout)
        if res.timed_out or res.returncode not in (0, 1):
            note.append(f"eslint: correzioni non calcolate ({first_line(res.stderr) or 'timeout'})")
            return []
        out = []
        for f in _json(res.stdout, []):
            rel = ctx.rel(f.get("filePath"))
            nuovo = f.get("output")
            originale = _testo(root, rel) if rel else None
            if not rel or not isinstance(nuovo, str) or originale is None or _uguali(nuovo, originale):
                continue
            if any(m.get("fatal") for m in f.get("messages") or []):
                note.append(f"{rel}: correzioni di eslint scartate: il file corretto non si legge")
                continue
            out.append(Cambio(rel, nuovo, "eslint", "ESLint: correzione automatica di una regola del progetto che "
                                                    "trova problemi (configurazione del progetto)", True))
        return out
    con_ts = _eslint_ts() if any(f.lower().endswith(_TS) for f in ctx.files) else None
    exe, config = con_ts if con_ts else (which("eslint"), TCV_ESLINT)
    if not exe:
        return []
    cmd = [exe, "-f", "json", "-c", str(config), "--no-warn-ignored"]
    for e in cfg.exclude:
        cmd += ["--ignore-pattern", safe_arg(e.rstrip("/") + ("/**" if e.endswith("/") else ""), "[scan].exclude")]
    res = run([*cmd, "."], cwd=root, timeout=cfg.timeout)
    if res.timed_out or res.returncode not in (0, 1):
        note.append(f"eslint: correzioni non calcolate ({first_line(res.stderr) or 'timeout'})")
        return []
    cambi = {c.rel: c for f in _json(res.stdout, []) if (c := _suggerimenti(root, ctx, f)) is not None}
    if not cambi:
        return []
    # la prova: le stesse regole sulla copia con i suggerimenti applicati
    prima = {rel: _conta_eslint(f) for f in _json(res.stdout, []) if (rel := ctx.rel(f.get("filePath"))) in cambi}
    copia = Copia(root)
    try:
        for rel, c in cambi.items():
            copia.scrivi(rel, c.nuovo)
        dopo_res = run([*cmd, *cambi], cwd=copia.dir, timeout=cfg.timeout)
        dopo: dict[str, Counter] = {}
        for f in _json(dopo_res.stdout, []) if dopo_res.returncode in (0, 1) else []:
            try:
                dopo[Path(str(f.get("filePath"))).resolve().relative_to(copia.dir.resolve()).as_posix()] = \
                    _conta_eslint(f)
            except ValueError:
                continue
    finally:
        copia.chiudi()
    out = []
    for rel, c in cambi.items():
        conti = dopo.get(rel)
        perche = _prova_conti(prima.get(rel, Counter()), conti, None)
        corrette = {e[1].removeprefix("eslint/") for e in c.etichette}
        if perche is None and conti is not None and not any(conti[r] < prima.get(rel, Counter())[r] for r in corrette):
            perche = "nessun problema sparisce"
        if perche:
            note.append(f"{rel}: suggerimenti di eslint scartati: {perche}")
            continue
        out.append(c)
    return out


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
    pezzi = []
    for m in f.get("messages") or []:
        s = (m.get("suggestions") or [None])[0]
        intervallo = ((s or {}).get("fix") or {}).get("range")
        if not m.get("ruleId") or not isinstance(intervallo, list) or len(intervallo) != 2:
            continue
        a, b = int(intervallo[0]), int(intervallo[1])
        if 0 <= a <= b <= len(dati) // 2:
            pezzi.append((a, b, str(s["fix"].get("text") or ""), int(m.get("line") or 0), str(m["ruleId"]),
                          str(s.get("desc") or m.get("message") or "")))
    scelti: list[tuple] = []
    for p in sorted(pezzi):
        if not scelti or p[0] >= scelti[-1][1]:
            scelti.append(p)
    if not scelti:
        return None
    for a, b, testo, *_resto in reversed(scelti):
        dati = dati[:2 * a] + testo.encode("utf-16-le") + dati[2 * b:]
    try:
        nuovo = ("\ufeff" if bom else "") + dati.decode("utf-16-le")
    except UnicodeDecodeError:
        return None
    etichette = [(riga, f"eslint/{regola}", f"ESLint {regola}: {desc}", False) for _a, _b, _t, riga, regola, desc in scelti]
    return Cambio(rel, nuovo, "eslint", "ESLint: suggerimento", False, etichette)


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
    dati = _json(res.stdout, {})
    commenti = dati.get("comments", []) if isinstance(dati, dict) else []
    da_correggere: dict[tuple[str, int], str] = {}
    prima: dict[str, Counter] = {}
    for c in commenti:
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
            originale = _testo(root, rel)
            if originale is None:
                continue
            copia.configurazioni(rel, (".shellcheckrc", "shellcheckrc"))  # i controlli spenti dal progetto
            copia.scrivi(rel, originale)
            diff = run([exe, "-f", "diff", f"--include=SC{codice}", rel], cwd=copia.dir, timeout=120).stdout
            nuovo = applica_diff(originale, diff) if diff.strip() else None
            if nuovo is None or _uguali(nuovo, originale):
                if diff.strip():
                    note.append(f"{rel}: correzione di shellcheck SC{codice} non applicabile (diff che non combacia)")
                continue
            copia.scrivi(rel, nuovo)
            dopo_dati = _json(run([exe, "-f", "json1", rel], cwd=copia.dir, timeout=120).stdout, {})
            dopo = Counter(f"SC{c.get('code')}" for c in (dopo_dati.get("comments", []) if isinstance(dopo_dati, dict)
                                                          else []))
            perche = _prova_conti(prima.get(rel, Counter()), dopo, f"SC{codice}")
            if perche:
                note.append(f"{rel}: correzione di shellcheck SC{codice} scartata: {perche}")
                continue
            out.append(Cambio(rel, nuovo, f"shellcheck/SC{codice}", f"shellcheck SC{codice}: {messaggio}", False))
    finally:
        copia.chiudi()
    return out


# ===================================================================== PSScriptAnalyzer
_PS = (".ps1", ".psm1")


def _psscriptanalyzer(root: Path, ctx, cfg, note: list[str], chiesto: bool = False) -> list[Cambio]:
    from tcv.correzioni import segnalati
    from tcv.runner import first_line, run
    from tcv.tools.powershell import _STILE, _host

    modulo, host = _eseguibile("psscriptanalyzer"), _host()
    file = [f for f in ctx.files if f.lower().endswith(_PS)]
    if not modulo or not host or not file:
        return []
    # solo i file dove l'ultima scansione ha trovato qualcosa di PSScriptAnalyzer (analizzarli tutti e' lento:
    # 47 secondi per i 139 script di THE PC); tutti solo se chiesto per nome
    report = segnalati(root)
    if report or not chiesto:
        file = [f for f in file if any(r.get("tool") == "psscriptanalyzer" for r in report.get(f, []))]
        if not file:
            return []
    originali = {rel: t for rel in file if (t := _testo(root, rel)) is not None}
    copia = Copia(root)
    try:
        for rel, t in originali.items():
            copia.scrivi(rel, t)
        q = lambda s: "'" + str(s).replace("'", "''") + "'"
        escludi = ",".join(_STILE)
        script = (f"Import-Module {q(modulo)} -ErrorAction Stop; $c = {q(copia.dir)}; "
                  f"$prima = @(Invoke-ScriptAnalyzer -Path $c -Recurse -ExcludeRule {escludi}); "
                  f"$null = Invoke-ScriptAnalyzer -Path $c -Recurse -Fix -ExcludeRule {escludi}; "
                  f"$dopo = @(Invoke-ScriptAnalyzer -Path $c -Recurse -ExcludeRule {escludi}); "
                  "@{prima = @($prima | Select-Object RuleName, ScriptPath, Line, Message, "
                  "@{n='Correggibile'; e={[bool]$_.SuggestedCorrections}}); "
                  "dopo = @($dopo | Select-Object RuleName, ScriptPath, Line)} | ConvertTo-Json -Depth 4 -Compress")
        res = run([host, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
                  cwd=copia.dir, timeout=cfg.timeout)
        if res.timed_out or res.returncode != 0:
            note.append(f"psscriptanalyzer: correzioni non calcolate ({first_line(res.stderr) or 'timeout'})")
            return []
        dati = _json(res.stdout, {})

        def rel_di(x: dict) -> str:
            try:
                return Path(str(x.get("ScriptPath"))).resolve().relative_to(copia.dir.resolve()).as_posix()
            except ValueError:
                return ""

        prima = [x for x in dati.get("prima") or [] if isinstance(x, dict)]
        dopo = [x for x in dati.get("dopo") or [] if isinstance(x, dict)]
        out = []
        for rel, originale in originali.items():
            nuovo = copia.leggi(rel)
            if nuovo is None or _uguali(nuovo, originale):
                continue
            conti_prima = Counter(x.get("RuleName") for x in prima if rel_di(x) == rel)
            conti_dopo = Counter(x.get("RuleName") for x in dopo if rel_di(x) == rel)
            corrette = [x for x in prima if rel_di(x) == rel and x.get("Correggibile")]
            perche = _prova_conti(conti_prima, conti_dopo, None)
            if perche is None and not any(conti_dopo[x.get("RuleName")] < conti_prima[x.get("RuleName")]
                                          for x in corrette):
                perche = "nessun problema sparisce"
            if perche:
                note.append(f"{rel}: correzioni di PSScriptAnalyzer scartate: {perche}")
                continue
            etichette = [(int(x.get("Line") or 0), f"psscriptanalyzer/{x.get('RuleName')}",
                          f"PSScriptAnalyzer {x.get('RuleName')}: {' '.join(str(x.get('Message') or '').split())[:200]}",
                          False) for x in corrette]
            out.append(Cambio(rel, nuovo, "psscriptanalyzer", "PSScriptAnalyzer: correzione suggerita", False,
                              etichette))
        return out
    finally:
        copia.chiudi()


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
            note.append(f"opengrep: correzioni non calcolate ({exc})")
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
        originale = _testo(root, rel)
        if originale is None:
            continue
        dati_b = originale.encode("utf-8")
        cambi: list[tuple[int, int, bytes]] = []
        for r in sorted(trovati, key=lambda r: int((r.get("start") or {}).get("offset") or 0)):
            a, b = int((r.get("start") or {}).get("offset") or -1), int((r.get("end") or {}).get("offset") or -1)
            if not 0 <= a <= b <= len(dati_b) or (cambi and a < cambi[-1][1]):
                continue
            cambi.append((a, b, r["extra"]["fix"].encode("utf-8")))
        for a, b, nuovo_pezzo in reversed(cambi):
            dati_b = dati_b[:a] + nuovo_pezzo + dati_b[b:]
        try:
            nuovo = dati_b.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if _uguali(nuovo, originale):
            continue
        perche = _prova_python(rel, nuovo)
        if perche:
            note.append(f"{rel}: correzione di opengrep {regola} scartata: {perche}")
            continue
        corto = regola.rsplit(".", 1)[-1]
        messaggio = " ".join(str((trovati[0].get("extra") or {}).get("message") or "").split())[:200]
        out.append(Cambio(rel, nuovo, f"opengrep/{corto}", f"opengrep {corto}: {messaggio}", False))
    return out


# ===================================================================== clippy
def _clippy(root: Path, ctx, cfg, note: list[str]) -> list[Cambio]:
    """`cargo clippy --fix` in una copia del progetto, con le stesse regole della scansione di TCV: clippy applica
    solo i suggerimenti che dice applicabili a macchina, e il compilatore li riverifica. Restano solo i pezzi
    cambiati dove clippy ha segnalato qualcosa (non le correzioni dei soli avvisi del compilatore). Compila il
    progetto: build.rs e macro girano."""
    from tcv.runner import first_line, run
    from tcv.tools.clippy import CRASH_ARGS, top_level_manifests

    exe = _eseguibile("clippy")
    if not exe or not ctx.cargo_manifests:
        return []
    copia = Copia(root, intera=True)
    out = []
    try:
        leggi = lambda rel: (root / rel).read_text(encoding="utf-8", errors="replace")
        etichette: dict[str, list[tuple[int, str, str, bool]]] = {}
        for manifest in top_level_manifests(ctx.cargo_manifests, leggi):
            cartella = copia.percorso(manifest).parent
            comune = ["--manifest-path", str(copia.percorso(manifest)), "--target-dir", str(copia.dir / ".tcv-target")]
            res = run([exe, "clippy", "--message-format=json", "--quiet", *comune, "--", *CRASH_ARGS],
                      cwd=copia.dir, timeout=cfg.timeout)
            trovate = suggerimenti_clippy(res.stdout, cartella, copia.dir)
            if not trovate:
                continue  # niente da correggere qui: non serve il secondo giro
            spente: list[str] = []
            for _giro in range(3):
                _tocca(cartella)  # dopo il primo giro il crate risulta gia' controllato: --fix non rifarebbe nulla
                # senza --quiet: con --quiet cargo non dice che ha tolto le correzioni perche' non compilavano
                res = run([exe, "clippy", "--fix", "--allow-no-vcs", "--allow-dirty", "--allow-staged",
                           *comune, "--", *CRASH_ARGS, *(a for lint in spente for a in ("-A", lint))],
                          cwd=copia.dir, timeout=cfg.timeout)
                if res.timed_out or res.returncode != 0:
                    note.append(f"clippy: {manifest}: correzioni non calcolate ({first_line(res.stderr) or 'timeout'})")
                    break
                rotto = clippy_rotto(res.stderr)
                if rotto is None:
                    break
                # cargo ha tolto tutte le correzioni del crate: si riprova senza quelle della regola colpevole
                nel_file = [c for r, n, c, _t in trovate if c not in spente and (r == rotto[0] or r.endswith("/" + rotto[0]))]
                esatte = {c for r, n, c, _t in trovate if c in nel_file and n == rotto[1]}
                vicine = esatte or {c for r, n, c, _t in trovate if c in nel_file and abs(n - rotto[1]) <= 2}
                colpevoli = sorted(vicine or set(nel_file))
                note.append(f"clippy: {manifest}: le correzioni di {', '.join(colpevoli) or 'clippy'} non compilano "
                            f"({rotto[0]}:{rotto[1]})" + (", riprovo senza" if colpevoli else ", nessuna applicata"))
                if not colpevoli:
                    break
                spente += colpevoli
            for rel, riga, codice, testo in trovate:
                if codice not in spente:
                    etichette.setdefault(rel, []).append((riga, f"clippy/{codice.removeprefix('clippy::')}",
                                                          f"clippy {codice.removeprefix('clippy::')}: {testo}", True))
        for rel, quali in sorted(etichette.items()):
            originale, nuovo = _testo(root, rel), copia.leggi(rel)
            if originale is None or nuovo is None or _uguali(nuovo, originale):
                continue
            out.append(Cambio(rel, nuovo, "clippy", "clippy: correzione applicabile a macchina", True, quali,
                              solo_etichettate=True))
    finally:
        copia.chiudi()
    return out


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
        if not riga.startswith("{"):
            continue
        try:
            msg = json.loads(riga)
        except ValueError:
            continue
        m = msg.get("message") or {} if isinstance(msg, dict) else {}
        codice = str((m.get("code") or {}).get("code") or "")
        if msg.get("reason") != "compiler-message" or not codice.startswith("clippy::"):
            continue
        spans = [s for figlio in m.get("children") or [] for s in figlio.get("spans") or []] + list(m.get("spans") or [])
        for s in spans:
            if s.get("suggestion_applicability") != "MachineApplicable":
                continue
            p = Path(str(s.get("file_name") or ""))
            p = p if p.is_absolute() else cartella / p
            try:
                rel = p.resolve().relative_to(base.resolve()).as_posix()
            except ValueError:
                continue  # un crate esterno o codice generato
            out.append((rel, int(s.get("line_start") or 0), codice, str(m.get("message") or "")))
    return out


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
        nuovo = c.nuovo  # il BOM resta com'era: PSScriptAnalyzer lo aggiunge a ogni file che corregge
        if not originale.startswith("\ufeff"):
            nuovo = nuovo.removeprefix("\ufeff")
        elif not nuovo.startswith("\ufeff"):
            nuovo = "\ufeff" + nuovo
        for p in da_testi(c.rel, originale, nuovo, c.regola, c.motivo, sicura=c.sicura):
            if p.riga and any(_IGNORATA.search(r) for r in p.prima.split("\n")):
                continue
            chiave = (p.file, p.riga, p.prima, p.dopo)
            if not c.sicura and chiave in sicuri:
                continue
            fine = p.riga + max(p.righe, 1) - 1
            etichetta = next((e for e in c.etichette if p.riga <= e[0] <= fine), None)
            if etichetta is None and c.solo_etichettate:
                continue
            if etichetta is None and c.etichette:  # un pezzo accanto al problema (una riga aggiunta sotto)
                etichetta = min(c.etichette, key=lambda e: min(abs(e[0] - p.riga), abs(e[0] - fine)))
            if etichetta is not None:
                p.regola, p.motivo, p.sicura = etichetta[1], etichetta[2], etichetta[3] and c.sicura
            if p.regola in _GIA_DI_TCV:
                continue
            if c.sicura:
                sicuri.add(chiave)
            out.append(p)
    return out


_SEMPLICI: dict[str, Callable[[Path, Any, Any, list[str]], list[Cambio]]] = {
    "ruff": _ruff, "zizmor": _zizmor, "shellcheck": _shellcheck, "opengrep": _opengrep, "clippy": _clippy}


def proponi(root: Path, ctx, Correzione, note: list[str], vuole, chieste: set[str] | None,
            untrusted: bool = False) -> list:
    """Le correzioni degli strumenti installati che `vuole`. clippy solo se in `chieste`."""
    from tcv.config import load_config

    try:
        cfg = load_config(root, untrusted=untrusted)
    except (OSError, ValueError) as exc:
        note.append(f"correzioni degli strumenti: impostazioni non lette ({exc})")
        return []
    cambi: list[Cambio] = []
    for nome in REGOLE:
        if not vuole(nome) or (nome in SOLO_SU_RICHIESTA and nome not in (chieste or set())):
            continue
        if untrusted and nome in ESEGUONO_IL_PROGETTO:
            note.append(f"{nome}: correzioni non calcolate, progetto non fidato (compila ed esegue il suo codice)")
            continue
        try:
            if nome == "eslint":
                cambi += _eslint(root, ctx, cfg, note, untrusted)
            elif nome == "psscriptanalyzer":
                cambi += _psscriptanalyzer(root, ctx, cfg, note, nome in (chieste or set()))
            else:
                cambi += _SEMPLICI[nome](root, ctx, cfg, note)
        except (OSError, ValueError) as exc:
            note.append(f"{nome}: correzioni non calcolate ({exc})")
    return _correzioni(root, cambi, Correzione)
