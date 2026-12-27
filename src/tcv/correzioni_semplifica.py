"""Le riscritture piu' corte dello strumento `semplifica` fra le correzioni (`semplifica/<regola>`).

Partono dai punti dell'ultima scansione e si rifanno sul codice di adesso: se il pezzo e' cambiato non si propone
niente. Non sono correzioni di problemi: non si applicano mai con «tutte», neanche quelle che danno lo stesso
risultato, ma solo chieste per id o per regola. Prima di scrivere, il file nuovo si rilegge: se non si legge piu', se il
punto e' ancora li' o se manca un import, quella riscrittura si annulla. Il codice del progetto non viene eseguito.
"""

from __future__ import annotations

import ast
import re
import sys
import tempfile
import tomllib
from collections import defaultdict
from pathlib import Path

from tcv.letture import albero_python, leggi_testo, righe
from tcv.lingua import Testo, inglese, tr
from tcv.runner import run, which
from tcv.semplificazioni import APPLICABILI, js, powershell, python
from tcv.semplificazioni.base import CHECK, RISPARMIO, SAFE, Proposta, limite_righe

PREFISSO = "semplifica/"
REGOLE = tuple(PREFISSO + r for r in APPLICABILI)
_PY = (".py", ".pyw")


def proponi(root: Path, ctx, risultati: list[dict], Correzione, note: list[str], vuole) -> list:
    """Le riscritture pronte (`after`) dei punti di `risultati`, controllate sul codice di adesso."""
    attesi = _applicabili(ctx.root, risultati, vuole)
    if not attesi:
        return []
    lettore = _Lettore(ctx)
    lette = lettore.proposte(ctx.root, [rel for rel in attesi if not rel.endswith(".rs")])
    out = [_correzione(ctx.root, rel, p, Correzione) for rel, trovate in lette.items() for p in trovate or ()
           if p.dopo and (p.regola, p.prima) in attesi[rel]]
    for rel, voci in attesi.items():
        if rel.endswith(".rs"):
            out += _da_clippy(ctx.root, rel, list(voci.values()), Correzione)
    if lettore.senza_node and any(rel.endswith(js.ESTENSIONI) for rel in attesi):
        note.append(tr("riscritture JavaScript non proposte: serve Node.js e tcv setup --only flow-js"))
    return sorted(out, key=lambda c: (c.file, c.riga))


def senza_non_chieste(correzioni: list, regole: set[str]) -> list:
    """Il codice da accorciare non e' un problema da risolvere: resta solo se la sua regola e' chiesta per nome."""
    return [c for c in correzioni if not c.regola.startswith(PREFISSO) or c.regola in regole]


def _applicabili(root: Path, risultati: list[dict], vuole) -> dict[str, dict[tuple[str, str], dict]]:
    """Per ogni file i punti della scansione con un «dopo» da applicare, per regola e codice di prima. Un percorso fuori
    dal progetto (un report cambiato a mano) non conta."""
    from tcv.correzioni import _nel_progetto
    attesi: dict[str, dict[tuple[str, str], dict]] = defaultdict(dict)
    for f in risultati:
        r = f.get("rewrite") or {}
        if r.get("after") and r.get("level") in (SAFE, CHECK) and vuole(PREFISSO + str(f.get("rule_id"))) \
                and _nel_progetto(root, str(f["path"])):
            attesi[str(f["path"])][str(f["rule_id"]), str(r["before"])] = f
    return attesi


def _nella_lingua(testo: str | None) -> str:
    return testo.en if isinstance(testo, Testo) and inglese() else str(testo or "")


def _correzione(root: Path, rel: str, p: Proposta, Correzione):
    motivo = _nella_lingua(p.messaggio)
    if p.rischio:
        motivo += tr(". Da controllare: {rischio}", rischio=_nella_lingua(p.rischio))
    c = Correzione(rel, p.inizio, p.prima, p.dopo, PREFISSO + p.regola, motivo, righe=p.fine - p.inizio + 1,
                   sicura=p.livello == SAFE)
    c.anche = [_import_python(root, rel, riga, Correzione, c) for riga in p.importa]
    return c


def _da_clippy(root: Path, rel: str, voci: list[dict], Correzione) -> list:
    """Rust: rifare il conto vorrebbe dire ricompilare; vale quello della scansione se il pezzo e' ancora uguale."""
    from tcv.lingua import messaggio_di, riscrittura_di
    testo = righe(leggi_testo(root / rel) or "")
    out = []
    for f in voci:
        r = riscrittura_di(f) or {}
        if "\n".join(testo[r["start"] - 1:r["end"]]) != r["before"]:
            continue
        motivo = messaggio_di(f) + (tr(". Da controllare: {rischio}", rischio=r["risk"]) if r.get("risk") else "")
        out.append(Correzione(rel, r["start"], r["before"], r["after"], PREFISSO + str(f["rule_id"]), motivo,
                              righe=r["end"] - r["start"] + 1, sicura=r["level"] == SAFE))
    return out


# ------------------------------------------------------------------ gli import che servono al «dopo»
def _import_python(root: Path, rel: str, riga: str, Correzione, di):
    """La correzione che aggiunge `from modulo import nome`: accanto agli altri nomi dello stesso modulo se c'e' gia',
    se no fra gli import in cima."""
    testo = leggi_testo(root / rel) or ""
    linee, (albero, _errore) = righe(testo), albero_python(testo)
    _da, modulo, _importa, nuovo = riga.split()
    corpo = _senza_docstring(albero)
    in_cima: list[ast.Import | ast.ImportFrom] = []
    for n in corpo:
        if not isinstance(n, (ast.Import, ast.ImportFrom)):
            break
        in_cima.append(n)
    motivo = tr("l'import che serve alla riscrittura della riga {riga}", riga=di.riga)
    stesso = next((n for n in in_cima if _ci_si_aggiunge(n, modulo, linee)), None)
    if stesso is not None:
        nomi = sorted({nuovo, *(a.name for a in stesso.names)}, key=str.lower)
        return Correzione(rel, stesso.lineno, linee[stesso.lineno - 1], f"from {modulo} import {', '.join(nomi)}",
                          di.regola, motivo, sicura=di.sicura)
    if in_cima:
        dove = ([n for n in in_cima if _viene_prima(n, modulo)] or in_cima)[-1].end_lineno or 1
        return Correzione(rel, dove, linee[dove - 1], riga, di.regola, motivo, sicura=di.sicura, dopo_la_riga=True)
    dove = min(n.lineno for n in (corpo[0], *getattr(corpo[0], "decorator_list", []))) if corpo else 1
    return Correzione(rel, dove, linee[dove - 1], f"{riga}\n\n{linee[dove - 1]}", di.regola, motivo, sicura=di.sicura)


def _senza_docstring(albero: ast.Module | None) -> list[ast.stmt]:
    corpo = albero.body if albero else []
    c_e = corpo and isinstance(corpo[0], ast.Expr) and isinstance(corpo[0].value, ast.Constant)
    return corpo[1:] if c_e else corpo


def _ci_si_aggiunge(n: ast.Import | ast.ImportFrom, modulo: str, linee: list[str]) -> bool:
    """`from modulo import a, b` su una riga, senza commenti ne' nomi cambiati: ci si mette un altro nome."""
    return (isinstance(n, ast.ImportFrom) and n.module == modulo and not n.level and n.lineno == n.end_lineno
            and "#" not in linee[n.lineno - 1] and all(a.asname is None and a.name != "*" for a in n.names))


def _viene_prima(n: ast.Import | ast.ImportFrom, modulo: str) -> bool:
    """L'import nuovo, che e' della libreria di Python, va dopo questo: gli `import x` della libreria e i
    `from x import` che vengono prima in ordine alfabetico."""
    if isinstance(n, ast.Import):
        return _della_libreria(n.names[0].name)
    return n.module == "__future__" or _della_libreria(n.module) and str(n.module) < modulo


def _della_libreria(modulo: str | None) -> bool:
    return str(modulo).split(".")[0] in sys.stdlib_module_names


# ------------------------------------------------------------------ rilettura
class _Lettore:
    """Rifa' le proposte dei file dati, con i limiti e le soglie del progetto."""

    def __init__(self, ctx):
        from tcv.config import load_config
        try:
            self.minimo = load_config(ctx.root).semplifica_min_saved
        except (OSError, ValueError):
            self.minimo = RISPARMIO
        self.ctx = ctx
        self.senza_node = False

    def proposte(self, radice: Path, file: list[str]) -> dict[str, list[Proposta] | None]:
        """Le proposte dei file che stanno sotto `radice`; None per un file che non si legge."""
        out: dict[str, list[Proposta] | None] = {}
        for rel in file:
            if rel.endswith(_PY):
                out[rel] = self._python(radice, rel)
            elif rel.lower().endswith(powershell.ESTENSIONI):
                out[rel] = powershell.proposte(_testo(radice, rel), minimo=self.minimo)
        script = [rel for rel in file if rel.endswith(js.ESTENSIONI)]
        return {**out, **(self._javascript(radice, script) if script else {})}

    def _python(self, radice: Path, rel: str) -> list[Proposta] | None:
        testo = _testo(radice, rel)
        albero, _riga = albero_python(testo)
        return None if albero is None else python.proposte(rel, testo, albero, limite_righe(self.ctx), self.minimo)

    def _javascript(self, radice: Path, file: list[str]) -> dict[str, list[Proposta] | None]:
        from tcv.tools.flow_js import parser_dir, parser_version
        node = which("node")
        if not node or parser_version() is None:
            self.senza_node = True
            return {}
        with tempfile.TemporaryDirectory(prefix="tcv-semplifica-") as cartella:
            try:
                letto = js.leggi(node, parser_dir(), radice, file, limite_righe(self.ctx, "javascript"), self.minimo,
                                 Path(cartella), 300)
            except js.NodeNonRiesce:
                return {rel: None for rel in file}
        return {rel: None if rel in letto.non_letti else letto.proposte.get(rel, []) for rel in file}


# ------------------------------------------------------------------ la prova prima di scrivere
def provate(root: Path, correzioni: list, note: list[str]) -> list:
    """Le correzioni con le riscritture provate una per una sul testo che ne verrebbe: quelle che non vanno si tolgono,
    con il perche' in `note`."""
    if not any(c.regola.startswith(PREFISSO) for c in correzioni):
        return correzioni
    from tcv.context import build_context
    lettore = _Lettore(build_context(root))
    tenute = [c for c in correzioni if not c.regola.startswith(PREFISSO)]
    for c in correzioni:
        if not c.regola.startswith(PREFISSO):
            continue
        perche = _non_va(root, lettore, tenute, c)
        if perche:
            note.append(tr("{file}:{riga}: {regola} annullata: {perche}", file=c.file, riga=c.riga, regola=c.regola,
                           perche=perche))
        else:
            tenute.append(c)
    return tenute


def _non_va(root: Path, lettore: _Lettore, tenute: list, c) -> str | None:
    """Perche' il file con questa riscrittura non va bene, o None."""
    from tcv.correzioni import testi_nuovi
    stesse = [x for x in tenute if x.file == c.file]
    senza = testi_nuovi(root, stesse).get(c.file) or _testo(root, c.file)
    con = testi_nuovi(root, [*stesse, c]).get(c.file)
    if con is None or con == senza:
        return tr("il codice e' cambiato dopo la scansione, o un'altra correzione tocca le stesse righe")
    if any(x.dopo.split("\n")[0] not in righe(con) for x in c.anche):
        return tr("l'import che serve non si puo' aggiungere")
    if c.file.endswith(".rs"):
        return _rust_si_legge(root, c.file, con)
    prima, dopo = _punti(lettore, c, senza), _punti(lettore, c, con)
    if dopo is None or (c.file.lower().endswith(powershell.ESTENSIONI) and not _powershell_si_legge(con)):
        return tr("il file non si leggerebbe piu'")
    return tr("il punto resterebbe com'e'") if dopo >= (prima or 0) else None


def _testo(root: Path, rel: str) -> str:
    """Il testo di un file che sta davvero sotto `root`; vuoto per un percorso con ../ scritto a mano nel report."""
    base = root.resolve()
    path = (base / rel).resolve()
    return (leggi_testo(path) or "") if path.is_relative_to(base) else ""


def _punti(lettore: _Lettore, c, testo: str) -> int | None:
    """Quante volte la riscrittura si propone ancora in un testo; None se non si legge."""
    with _copia(c.file, testo) as radice:
        trovate = lettore.proposte(Path(radice), [c.file]).get(c.file)
    if trovate is None:
        return None
    return sum(p.regola == c.regola.removeprefix(PREFISSO) and p.prima == c.prima for p in trovate)


def _copia(rel: str, testo: str) -> tempfile.TemporaryDirectory:
    """Una cartella provvisoria con il solo file `rel`."""
    cartella = tempfile.TemporaryDirectory(prefix="tcv-semplifica-")
    base = Path(cartella.name).resolve()
    path = (base / rel).resolve()
    if not path.is_relative_to(base):  # un percorso con ../ scritto a mano nel report
        raise ValueError(rel)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(testo, encoding="utf-8", newline="")
    return cartella


def _powershell_si_legge(testo: str) -> bool:
    """Il lettore di PowerShell non trova errori (legge, non esegue); falso se PowerShell non c'e'."""
    guscio = which("pwsh") or which("powershell")
    if not guscio:
        return False
    with _copia("prova.ps1", "\ufeff" + testo.removeprefix("\ufeff")) as radice:
        res = run([guscio, "-NoProfile", "-NonInteractive", "-Command",
                   "$e = $null; [void][System.Management.Automation.Language.Parser]::ParseFile($env:TCV_FILE, "
                   "[ref]$null, [ref]$e); 'errori=' + $e.Count"], timeout=60,
                  env={"TCV_FILE": str(Path(radice) / "prova.ps1")})
    return "errori=0" in res.stdout


def _rust_si_legge(root: Path, rel: str, testo: str) -> str | None:
    """rustfmt legge il file nuovo (non lo compila); senza rustfmt non si puo' controllare e non si applica."""
    exe = which("rustfmt")
    if not exe:
        return tr("manca rustfmt per controllare che il file si legga ancora")
    with _copia(rel, testo) as radice:
        res = run([exe, "--edition", _edizione(root, rel), "--emit", "stdout", Path(rel).name],
                  cwd=(Path(radice) / rel).parent, timeout=60)
    # i moduli degli altri file qui non ci sono («Error writing files»): contano solo gli errori di lettura
    return tr("il file non si leggerebbe piu'") if re.search(r"^error", res.stderr, re.M) else None


def _edizione(root: Path, rel: str) -> str:
    """L'edizione di Rust scritta nel `Cargo.toml` piu' vicino al file, senza uscire dal progetto."""
    base = root.resolve()
    for cartella in (base / rel).resolve().parents:
        if not cartella.is_relative_to(base):
            break
        testo = _testo(base, (cartella / "Cargo.toml").relative_to(base).as_posix())
        if testo:
            try:
                edizione = (tomllib.loads(testo).get("package") or {}).get("edition")
            except tomllib.TOMLDecodeError:
                edizione = None
            return edizione if isinstance(edizione, str) else "2021"
    return "2021"
