"""TypeScript: il controllo dei tipi del compilatore (`tsc --noEmit`) con il tsconfig.json del progetto.

Serve con le dipendenze installate (node_modules): senza, ogni import diventa un errore e
il risultato non vale niente. Se mancano:
- con `[typescript] dipendenze = "installa"` (o TCV_TS_DIPENDENZE=installa) TCV le installa
  con il gestore del lockfile (pnpm, npm, yarn) senza eseguire gli script dei pacchetti e
  senza i file di configurazione che contengono codice (.pnpmfile.cjs); mai per un progetto
  non fidato;
- altrimenti lo strumento non parte e lo dice.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.runner import first_line, run, which
from tcv.tools.base import Tool, ToolFailure
from tcv.lingua import N_, tr

_RIGA = re.compile(r"^(?P<file>[^(\n]+)\((?P<riga>\d+),(?P<col>\d+)\): error (?P<codice>TS\d+): (?P<msg>.*)$")
# errori che vengono da cio' che manca intorno al codice, non dal codice
_AMBIENTE = {"TS2307", "TS2688", "TS7016", "TS2792", "TS6053", "TS5083"}


def _gestore(root: Path) -> tuple[str, list[str]] | None:
    """Il comando che installa le dipendenze dal lockfile, senza script."""
    if (root / "pnpm-lock.yaml").is_file():
        return "pnpm", ["install", "--frozen-lockfile", "--ignore-scripts", "--ignore-pnpmfile", "--reporter=silent"]
    if (root / "package-lock.json").is_file() or (root / "npm-shrinkwrap.json").is_file():
        return "npm", ["ci", "--ignore-scripts", "--no-fund", "--no-audit", "--loglevel=error"]
    if (root / "yarn.lock").is_file() and not (root / ".yarnrc.yml").is_file():  # yarn berry: plugin = codice
        return "yarn", ["install", "--frozen-lockfile", "--ignore-scripts", "--silent"]
    return None


def parse_tsc(testo: str, ctx: ProjectContext) -> list[Finding]:
    out = []
    for r in testo.splitlines():
        m = _RIGA.match(r.strip())
        if not m or m.group("codice") in _AMBIENTE:
            continue
        out.append(Finding(tool="tsc", rule_id=m.group("codice"), message=m.group("msg"), severity=Severity.MEDIUM,
                           category=Category.BUG, path=ctx.rel(str(ctx.root / m.group("file").strip())),
                           line=int(m.group("riga"))))
    return out


def _vuole_installare(root: Path) -> bool:
    if (os.environ.get("TCV_TS_DIPENDENZE") or "").lower() == "installa":
        return True
    try:
        import tomllib
        dati = tomllib.loads((root / ".tcv.toml").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return str((dati.get("typescript") or {}).get("dipendenze", "")).lower() == "installa"


class Tsc(Tool):
    name = "tsc"
    solo_progetto_intero = True
    description = N_("TypeScript: il controllo dei tipi del compilatore con il tsconfig.json del progetto")
    executables = ("tsc",)
    license = "Apache-2.0"
    install = {"any": N_("tcv setup --only tsc (oppure le dipendenze del progetto, che di solito lo hanno)")}

    # Il tsc in node_modules\.bin e' un programma del progetto (lo lancia node, con il codice che il progetto
    # mette li'): con --untrusted non parte mai, neanche per chiedergli la versione; serve quello di TCV.

    def execute(self, ctx, cfg, workdir, cache=None):
        self._non_fidato = cfg.untrusted  # applicable() non riceve la configurazione
        return super().execute(ctx, cfg, workdir, cache)

    def applicable(self, ctx: ProjectContext):
        if not (ctx.root / "tsconfig.json").is_file():
            return False, tr("nessun tsconfig.json nella radice del progetto")
        locale = ctx.root / "node_modules" / ".bin" / ("tsc.cmd" if os.name == "nt" else "tsc")
        non_fidato = getattr(self, "_non_fidato", False)
        self._locale = str(locale) if locale.is_file() and not non_fidato else None
        if non_fidato and locale.is_file() and not which("tsc"):
            return False, tr("progetto non fidato: il tsc del progetto (node_modules) e' codice del progetto e TCV "
                             "non lo lancia; tcv setup --only tsc installa il suo")
        if not (ctx.root / "node_modules").is_dir() and not _vuole_installare(ctx.root):
            return False, (tr("servono le dipendenze del progetto (node_modules): installarle (npm ci --ignore-scripts) "
                           "o mettere [typescript] dipendenze = \"installa\" in .tcv.toml"))
        return True, ""

    def executable(self):
        return getattr(self, "_locale", None) or which("tsc")

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        moduli = ctx.root / "node_modules"
        nota = ""
        if not moduli.is_dir():
            gestore = _gestore(ctx.root)
            if cfg.untrusted:
                raise ToolFailure(tr("progetto non fidato: TCV non installa le sue dipendenze"))
            if not gestore or not which(gestore[0]):
                raise ToolFailure(tr("nessun lockfile riconosciuto o manca {gestore}", gestore=gestore[0] if gestore else "npm"))
            res = run([which(gestore[0]) or gestore[0], *gestore[1]], cwd=ctx.root, timeout=min(cfg.timeout, 1200))
            if res.returncode != 0:
                raise ToolFailure(tr("{gestore} non ha installato le dipendenze: {messaggio}", gestore=gestore[0],
                                     messaggio=first_line(res.stderr) or first_line(res.stdout)))
            nota = tr("; dipendenze installate con {gestore} (senza script)", gestore=gestore[0])
        locale = moduli / ".bin" / ("tsc.cmd" if os.name == "nt" else "tsc")
        del_progetto = locale.is_file() and not cfg.untrusted
        eseguibile = str(locale) if del_progetto else exe
        res = run([eseguibile, "-p", "tsconfig.json", "--noEmit", "--pretty", "false"], cwd=ctx.root,
                  timeout=cfg.timeout)
        if res.timed_out:
            raise ToolFailure("timeout")
        uscita = (res.stdout or "") + (res.stderr or "")
        if res.returncode != 0 and "error TS" not in uscita:
            raise ToolFailure(first_line(uscita) or f"exit code {res.returncode}")
        trovati = parse_tsc(uscita, ctx)
        quale = tr("tsc del progetto (node_modules: esegue codice del progetto)") if del_progetto else tr("tsc di TCV")
        return trovati, quale + nota
