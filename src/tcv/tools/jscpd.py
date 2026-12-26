"""jscpd: blocchi di codice copiati (piu' di 150 linguaggi).

Una copia che poi diverge porta difetti: si corregge un punto e non l'altro. Si segnalano
solo i blocchi lunghi (almeno 100 token); quelli nei collaudi e nel codice generato non
contano. Gravita' low dalle 40 righe in su, info sotto.

Solo il codice: testi e dati (csv, txt, Markdown, licenze, traduzioni) non si leggono, perche' due righe
uguali in un file di dati non sono una correzione da fare due volte.
"""

from __future__ import annotations

import json
from pathlib import Path

from tcv.config import Config
from tcv.context import DEFAULT_EXCLUDED_DIRS, ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.runner import first_line, run
from tcv.tools.base import Tool, ToolFailure
from tcv.lingua import M_, N_, tr

MIN_TOKEN = 100
# Formati di jscpd che non sono codice: testi e dati. Non si leggono (FUORI) e, se jscpd li riconosce da un'altra
# estensione, i loro doppioni si scartano (NON_CODICE).
NON_CODICE = {"csv", "txt", "markdown", "asciidoc", "rest", "textile", "wiki", "latex", "log", "arff", "gettext",
              "diff"}
FUORI = ("csv", "tsv", "txt", "md", "markdown", "rst", "adoc", "asciidoc", "textile", "tex", "log", "arff", "po",
         "pot", "diff", "patch")


def parse_jscpd(testo: str, ctx: ProjectContext) -> list[Finding]:
    try:
        dati = json.loads(testo or "{}")
    except json.JSONDecodeError as exc:
        raise ToolFailure(tr("report non JSON: {errore}", errore=exc)) from exc
    out = []
    for d in dati.get("duplicates") or []:
        if str(d.get("format") or "").lower() in NON_CODICE:
            continue
        a, b = d.get("firstFile") or {}, d.get("secondFile") or {}
        righe = int(d.get("lines") or 0)
        pa, pb = ctx.rel(str(ctx.root / str(a.get("name", "")))), ctx.rel(str(ctx.root / str(b.get("name", ""))))
        dove = (f"{pb}:{b.get('start')}-{b.get('end')}" if pb != pa
                else M_("righe {inizio}-{fine}", inizio=b.get("start"), fine=b.get("end")))
        out.append(Finding(tool="jscpd", rule_id="codice-duplicato", category=Category.QUALITY,
                           severity=Severity.LOW if righe >= 40 else Severity.INFO, path=pa, line=a.get("start"),
                           message=M_("{n} righe ({formato}) copiate uguali in {dove}: una correzione fatta in un "
                                      "punto va fatta anche nell'altro; meglio una funzione sola", n=righe,
                                      formato=d.get("format"), dove=dove)))
    return out


class Jscpd(Tool):
    name = "jscpd"
    solo_progetto_intero = True
    description = N_("Blocchi di codice copiati (oltre 150 linguaggi): le copie che divergono portano difetti")
    executables = ("jscpd",)
    cacheable = True
    license = "MIT"
    install = {"any": N_("tcv setup --only jscpd (npm, senza script)")}

    def applicable(self, ctx: ProjectContext):
        return bool(ctx.languages), tr("nessun codice riconosciuto")

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        escludi = sorted({*DEFAULT_EXCLUDED_DIRS, "dist", "build", "tcv-report", "coverage",
                          *(e.rstrip("/") for e in cfg.exclude)})
        ignora = ",".join([*(f"**/{e}/**" for e in escludi), "**/*.min.js", "**/*.lock", "**/*-lock.*", "**/*.svg",
                           "**/*.json", *(f"**/*.{x}" for x in FUORI)])
        uscita = workdir / "jscpd"
        res = run([exe, "--silent", "--reporters", "json", "--output", str(uscita), "--min-tokens", str(MIN_TOKEN),
                   "--ignore", ignora, "."], cwd=ctx.root, timeout=cfg.timeout)
        report = uscita / "jscpd-report.json"
        if res.timed_out:
            raise ToolFailure("timeout")
        if not report.is_file():
            raise ToolFailure(first_line(res.stderr) or first_line(res.stdout) or f"exit code {res.returncode}")
        out = parse_jscpd(report.read_text(encoding="utf-8", errors="replace"), ctx)
        return out, tr("blocchi di almeno {token} token", token=MIN_TOKEN)
