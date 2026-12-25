"""Mutation testing, solo su richiesta: mutmut per Python, Stryker per JavaScript/TypeScript.

Lo strumento cambia il codice a piccoli passi (un `<` che diventa `<=`, un `+` che diventa `-`, un `return x`
che diventa `return None`) e per ogni cambio fa girare i collaudi. Se passano lo stesso, la mutazione
"sopravvive": quella riga potrebbe essere sbagliata e nessun collaudo se ne accorgerebbe. E' il modo piu' diretto
di misurare quanto valgono i collaudi, ma e' lento (i collaudi girano centinaia di volte) ed esegue il codice del
progetto: spento di default, mai con --untrusted. Si accende con `--only mutazioni` (o `strumenti=mutazioni`) o
con `[mutation] enabled = true`.

Lavora su una copia del progetto nella cartella provvisoria di TCV: mutmut e Stryker scrivono i file mutati e i
report accanto al codice, e il progetto non deve cambiare. Servono installati nel progetto: mutmut nel Python del
progetto (`pip install mutmut`), Stryker tra le sue dipendenze (`npm i -D @stryker-mutator/core`).
"""

from __future__ import annotations

import json
import os
import re
import shutil
from pathlib import Path, PurePosixPath

from tcv.config import Config
from tcv.context import DEFAULT_EXCLUDED_DIRS, ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.runner import first_line, run
from tcv.tools.base import Tool, ToolFailure
from tcv.tools.complexity import function_spans
from tcv.tools.tests_runner import project_python
from tcv.lingua import M_, N_, tr

_SOPRAVVISSUTA = 0          # mutmut: i collaudi passano con la mutazione
_UCCISA = {1, 3}
_NOME_MUTANTE = re.compile(r"^x(?:_|ǁ)(?P<nome>.+?)__mutmut_\d+$")


def _relativo(percorso: str, copia: Path) -> str:
    """Un percorso del report di Stryker (relativo alla copia, o assoluto dentro la copia) come percorso del
    progetto."""
    p = Path(percorso)
    if p.is_absolute():
        try:
            return p.resolve().relative_to(copia.resolve()).as_posix()
        except ValueError:
            return p.as_posix()
    return PurePosixPath(percorso.replace("\\", "/")).as_posix()


def _stryker(root: Path) -> Path | None:
    bin_ = root / "node_modules" / ".bin"
    for nome in ("stryker.cmd", "stryker") if os.name == "nt" else ("stryker",):
        if (bin_ / nome).is_file():
            return bin_ / nome
    return None


def copia_progetto(root: Path, dest: Path, node_modules: bool) -> None:
    """Copia il progetto senza .git, ambienti virtuali e cartelle di compilazione; node_modules (se serve) non si
    copia ma si collega (junction su Windows, collegamento simbolico altrove): Stryker la legge e basta."""
    escluse = set(DEFAULT_EXCLUDED_DIRS)
    shutil.copytree(root, dest, ignore=lambda _d, nomi: [n for n in nomi if n in escluse], symlinks=True)
    sorgente = root / "node_modules"
    if node_modules and sorgente.is_dir():
        if os.name == "nt":
            import _winapi
            _winapi.CreateJunction(str(sorgente), str(dest / "node_modules"))
        else:
            os.symlink(sorgente, dest / "node_modules", target_is_directory=True)


def leggi_mutmut(cartella: Path) -> tuple[dict[tuple[str, str], int], int, int]:
    """Dai file .meta di mutmut 3 (mutants/<file>.py.meta): (file, funzione) -> mutazioni sopravvissute, uccise,
    totale."""
    sopravvissute: dict[tuple[str, str], int] = {}
    uccise = totale = 0
    for meta in sorted(cartella.rglob("*.meta")):
        try:
            dati = json.loads(meta.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        rel = meta.relative_to(cartella).as_posix().removesuffix(".meta")
        for chiave, esito in (dati.get("exit_code_by_key") or {}).items():
            if esito is None:
                continue  # non provata
            totale += 1
            if esito in _UCCISA:
                uccise += 1
            elif esito == _SOPRAVVISSUTA:
                m = _NOME_MUTANTE.match(str(chiave).rsplit(".", 1)[-1])
                funzione = m.group("nome").replace("ǁ", ".") if m else "?"
                sopravvissute[(rel, funzione)] = sopravvissute.get((rel, funzione), 0) + 1
    return sopravvissute, uccise, totale


def leggi_stryker(testo: str) -> tuple[dict[str, list[int]], int, int]:
    """Dal report JSON di Stryker (schema mutation-testing-elements): file -> righe delle mutazioni sopravvissute
    (anche quelle che nessun collaudo raggiunge), uccise, totale (senza quelle che non compilano o ignorate)."""
    try:
        dati = json.loads(testo)
    except ValueError as exc:
        raise ToolFailure(tr("report di Stryker non valido: {errore}", errore=exc)) from exc
    righe: dict[str, list[int]] = {}
    uccise = totale = 0
    for percorso, info in (dati.get("files") or {}).items():
        for m in (info or {}).get("mutants") or []:
            stato = m.get("status")
            if stato in ("CompileError", "RuntimeError", "Ignored", "Pending"):
                continue
            totale += 1
            if stato in ("Killed", "Timeout"):
                uccise += 1
            elif stato in ("Survived", "NoCoverage"):
                riga = ((m.get("location") or {}).get("start") or {}).get("line")
                righe.setdefault(percorso, []).append(int(riga) if isinstance(riga, int) else 0)
    return righe, uccise, totale


class Mutazioni(Tool):
    name = "mutazioni"
    description = (N_("Mutation testing, solo su richiesta (mutmut per Python, Stryker per JS/TS): le righe che "
                   "potrebbero essere sbagliate senza che un collaudo se ne accorga. Lento, esegue i collaudi"))
    builtin = True
    runs_project_code = True

    _acceso = False

    def execute(self, ctx, cfg, workdir, cache=None):
        self._acceso = cfg.mutation_enabled or self.name in cfg.richiesti
        return super().execute(ctx, cfg, workdir)

    def _quale(self, ctx: ProjectContext) -> str | None:
        if ctx.has_language("python") and any(ctx.is_test_path(f) and f.endswith(".py") for f in ctx.files):
            return "mutmut"
        if (ctx.has_language("javascript") or ctx.has_language("typescript")) and _stryker(ctx.root):
            return "stryker"
        return None

    def applicable(self, ctx: ProjectContext):
        if not self._acceso:
            return False, (tr("spento: si chiede con --only mutazioni o [mutation] enabled = true (esegue i collaudi del "
                           "progetto molte volte: lento)"))
        if not self._quale(ctx):
            return False, (tr("servono collaudi Python (con mutmut nel Python del progetto) o Stryker tra le "
                           "dipendenze JavaScript (node_modules/.bin/stryker)"))
        return True, ""

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        quale = self._quale(ctx)
        copia = workdir / "copia"
        copia_progetto(ctx.root, copia, node_modules=quale == "stryker")
        if quale == "mutmut":
            return self._mutmut(ctx, cfg, copia)
        return self._stryker(ctx, cfg, copia)

    def _mutmut(self, ctx: ProjectContext, cfg: Config, copia: Path):
        py = project_python(ctx.root)
        if run([py, "-c", "import mutmut"], cwd=copia, timeout=60).returncode != 0:
            raise ToolFailure(tr("mutmut non installato nel Python del progetto ({python}): pip install mutmut", python=py))
        res = run([py, "-m", "mutmut", "run"], cwd=copia, timeout=cfg.mutation_timeout)
        if res.timed_out:
            raise ToolFailure(tr("mutmut non ha finito entro {secondi} s ([mutation] timeout)", secondi=cfg.mutation_timeout))
        cartella = copia / "mutants"
        if not cartella.is_dir():
            raise ToolFailure(first_line(res.stderr) or first_line(res.stdout) or f"exit code {res.returncode}")
        sopravvissute, uccise, totale = leggi_mutmut(cartella)
        out = []
        spans: dict[str, dict[str, int]] = {}
        for (rel, funzione), quante in sorted(sopravvissute.items()):
            if rel not in spans:
                try:
                    testo = (ctx.root / rel).read_text(encoding="utf-8", errors="replace")
                except OSError:
                    testo = ""
                spans[rel] = {n: riga for n, riga, _f, _c in function_spans(testo)}
            dove = M_("in '{funzione}'", funzione=funzione)
            out.append(self._risultato(rel, spans[rel].get(funzione), quante, dove))
        return out, self._punteggio("mutmut", uccise, totale)

    def _stryker(self, ctx: ProjectContext, cfg: Config, copia: Path):
        exe = _stryker(ctx.root)
        if exe is None:
            raise ToolFailure(tr("Stryker non installato nel progetto: npm i -D @stryker-mutator/core"))
        res = run([str(exe), "run", "--reporters", "json"], cwd=copia, timeout=cfg.mutation_timeout)
        if res.timed_out:
            raise ToolFailure(tr("Stryker non ha finito entro {secondi} s ([mutation] timeout)", secondi=cfg.mutation_timeout))
        report = copia / "reports" / "mutation" / "mutation.json"
        if not report.is_file():
            raise ToolFailure(first_line(res.stderr) or first_line(res.stdout) or f"exit code {res.returncode}")
        righe, uccise, totale = leggi_stryker(report.read_text(encoding="utf-8", errors="replace"))
        out = []
        for percorso, numeri in sorted(righe.items()):
            rel = _relativo(percorso, copia)
            numeri = sorted(set(numeri))
            elenco = ", ".join(map(str, numeri[:8])) + (" ..." if len(numeri) > 8 else "")
            out.append(self._risultato(rel, numeri[0] or None, len(numeri), M_("(righe {righe})", righe=elenco)))
        return out, self._punteggio("Stryker", uccise, totale)

    @staticmethod
    def _risultato(rel: str, riga: int | None, quante: int, dove: str) -> Finding:
        cosa = M_("una mutazione sopravvissuta") if quante == 1 else M_("{n} mutazioni sopravvissute", n=quante)
        return Finding(tool="mutazioni", rule_id="mutazione-sopravvissuta", category=Category.QUALITY,
                       severity=Severity.LOW, path=rel, line=riga,
                       message=M_("{cosa} {dove}: il codice e' stato cambiato e i collaudi sono passati lo stesso; un "
                                  "errore vero in quel punto non lo troverebbe nessuno", cosa=cosa, dove=dove))

    @staticmethod
    def _punteggio(chi: str, uccise: int, totale: int) -> str:
        if not totale:
            return f"{chi}: nessuna mutazione provata"
        return f"{chi}: {uccise} mutazioni su {totale} scoperte dai collaudi ({100 * uccise // totale}%)"
