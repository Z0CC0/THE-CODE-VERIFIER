"""Il codice che si puo' riscrivere molto piu' corto: prima, dopo, righe risparmiate e che cosa puo' cambiare.

Non sono errori: categoria quality, gravita' info, un gruppo a parte (simplify) che non entra nel voto. Si propone solo
cio' che toglie almeno [semplifica] min_saved righe, contate sul «dopo» gia' impaginato con il limite di lunghezza del
progetto; se il «dopo» si legge peggio non si dice niente. Le forme per lingua stanno in tcv/semplificazioni/. La parte
Rust arriva da clippy (vedi tools/clippy.py), nella stessa esecuzione che TCV fa gia'. Il codice del progetto non viene
mai eseguito.
"""

from __future__ import annotations

import ast
from collections.abc import Iterable
from pathlib import Path

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.filters import motivo_generato
from tcv.letture import albero_python, leggi_testo, righe
from tcv.lingua import N_, tr
from tcv.models import SEMPLIFICA, Category, Finding, Severity
from tcv.runner import which
from tcv.semplificazioni import js, powershell, python
from tcv.semplificazioni.base import Proposta, limite_righe
from tcv.semplificazioni.gemelle import Funzione, Progetto, funzioni_python, proposta_gemelle, raggruppa
from tcv.semplificazioni.importazioni import Importazioni
from tcv.tools.base import Tool
from tcv.tools.flow_js import parser_dir, parser_version, select_files

_PY = (".py", ".pyw")
MAX_FILE_JS = 4000


def risultato(rel: str, p: Proposta) -> Finding:
    """Una proposta come risultato del report."""
    riscrittura = {"start": p.inizio, "end": p.fine, "before": p.prima, "after": p.dopo, "saved": p.risparmio,
                   "level": p.livello, "risk": p.rischio,
                   "places": [list(x) for x in p.posti] or [[rel, p.inizio, p.fine]]}
    if p.importa:
        riscrittura["imports"] = p.importa
    return Finding(tool=SEMPLIFICA, rule_id=p.regola, message=p.messaggio, severity=Severity.INFO, category=Category.QUALITY,
                   path=rel, line=p.inizio, rewrite=riscrittura)


class Semplifica(Tool):
    name = SEMPLIFICA
    description = N_("Interno: codice che si puo' riscrivere molto piu' corto (cicli, tabelle, funzioni gemelle), con "
                     "prima, dopo e righe risparmiate")
    builtin = True
    cacheable = True

    def applicable(self, ctx: ProjectContext):
        lingue = any(ctx.has_language(x) for x in ("python", "javascript", "typescript"))
        return (lingue or any(f.lower().endswith(powershell.ESTENSIONI) for f in ctx.scan_files),
                tr("nessun file Python, JavaScript, TypeScript o PowerShell"))

    def cache_options(self, cfg: Config) -> dict:
        return {"min_saved": cfg.semplifica_min_saved, "parser": parser_version() if which("node") else None}

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        return _Lettura(ctx, cfg, workdir).tutto()


class _Lettura:
    """Una scansione: i file letti una volta sola, le proposte per file e poi le funzioni gemelle fra tutti."""

    def __init__(self, ctx: ProjectContext, cfg: Config, workdir: Path):
        self.ctx, self.cfg, self.workdir = ctx, cfg, workdir
        self.minimo = cfg.semplifica_min_saved
        self.gemelle = ctx.changed is None  # una copia puo' stare in un file non cambiato: solo sul progetto intero
        self.testi: dict[str, str] = {}
        self.alberi: dict[str, ast.Module] = {}
        self.importazioni = Importazioni(set())
        self.note: list[str] = []

    def tutto(self) -> tuple[list[Finding], str]:
        out = [*self._python(), *self._powershell()]
        funzioni = funzioni_python(self.alberi) if self.gemelle else []
        self.importazioni = Importazioni(set(self.alberi))
        for rel, albero in self.alberi.items() if self.gemelle else ():
            self.importazioni.leggi_python(rel, albero)
        letto = self._javascript()
        for rel, proposte in letto.proposte.items():
            out += [risultato(rel, p) for p in proposte]
        out += self._gemelle([*funzioni, *letto.funzioni], letto)
        out.sort(key=lambda f: (f.path or "", f.line or 0, f.rule_id))
        tolte = sum(f.rewrite["saved"] for f in out if f.rewrite)
        return out, "; ".join([tr("{n} righe in meno in {punti} punti", n=tolte, punti=len(out)), *self.note])

    def _miei(self, file: Iterable[str]) -> list[str]:
        """I file del programma: collaudi ed esempi ripetono apposta."""
        return [f for f in file if not self.ctx.is_test_path(f) and not self.ctx.is_example_path(f)]

    def _testo(self, rel: str) -> str | None:
        """Il testo di un file scritto a mano, o None (illeggibile, generato, copia di una libreria)."""
        testo = leggi_testo(self.ctx.root / rel)
        if testo is None:
            self.ctx.segna_non_testo(SEMPLIFICA, rel)
            return None
        if motivo_generato(rel, testo):
            return None
        self.testi[rel] = testo
        return testo

    def _python(self) -> list[Finding]:
        out: list[Finding] = []
        limite = limite_righe(self.ctx)
        for rel in self._miei(f for f in self.ctx.scan_files if f.endswith(_PY)):
            testo = self._testo(rel)
            if testo is None:
                continue
            albero, riga = albero_python(testo)
            if albero is None:
                self.ctx.segna_sintassi(SEMPLIFICA, rel, riga)
                continue
            self.alberi[rel] = albero
            out += [risultato(rel, p) for p in python.proposte(rel, testo, albero, limite, self.minimo)]
        return out

    def _powershell(self) -> list[Finding]:
        out: list[Finding] = []
        for rel in self._miei(f for f in self.ctx.scan_files if f.lower().endswith(powershell.ESTENSIONI)):
            testo = self._testo(rel)
            out += [risultato(rel, p) for p in powershell.proposte(testo or "", minimo=self.minimo)]
        return out

    def _javascript(self) -> js.Letto:
        ctx = self.ctx
        if not (ctx.has_language("javascript") or ctx.has_language("typescript")):
            return js.Letto()
        node = which("node")
        if not node or parser_version() is None:
            self.note.append(tr("JavaScript e TypeScript non letti: serve Node.js e tcv setup --only flow-js"))
            return js.Letto()
        file = self._miei(select_files(ctx)[0])
        if not self.gemelle:
            file = [f for f in file if f in set(ctx.scan_files)]
        file = [f for f in file if self._testo(f) is not None]
        if len(file) > MAX_FILE_JS:
            self.note.append(tr("letti solo i primi {n} file JavaScript e TypeScript", n=MAX_FILE_JS))
        self.workdir.mkdir(parents=True, exist_ok=True)
        try:
            letto = js.leggi(node, parser_dir(), ctx.root, file[:MAX_FILE_JS], limite_righe(ctx, "javascript"),
                             self.minimo, self.workdir, self.cfg.timeout)
        except js.NodeNonRiesce as exc:
            self.note.append(tr("JavaScript e TypeScript non letti: {motivo}", motivo=exc))
            return js.Letto()
        if letto.non_letti:
            self.note.append(tr("non leggibili: {elenco}", elenco=", ".join(letto.non_letti[:5])))
        return letto

    def _gemelle(self, funzioni: list[Funzione], letto: js.Letto) -> list[Finding]:
        if not self.gemelle:
            self.note.append(tr("funzioni gemelle: solo nelle scansioni di tutto il progetto"))
            return []
        imp = self.importazioni
        imp.file |= set(letto.importa)
        imp.importa.update(letto.importa)
        progetto = Progetto(imp.importa, lambda rel: righe(self.testi[rel]), imp.file, imp.nomi)
        proposte = [proposta_gemelle(g, progetto, self.minimo) for g in raggruppa(funzioni, imp.programmi().get)]
        return [risultato(p.posti[0][0], p) for p in proposte if p]
