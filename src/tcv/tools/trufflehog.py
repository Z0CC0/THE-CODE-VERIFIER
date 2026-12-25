"""trufflehog: segreti verificati, cioe' segreti trovati nei file e nella storia Git che funzionano ancora.

Per ogni segreto trovato trufflehog chiede al servizio (GitHub, AWS, Slack, Stripe...) se e' ancora valido:
quindi MANDA il segreto a quel servizio. Per questo e' spento per impostazione predefinita, si accende solo
su richiesta (`tcv scan --verifica-segreti` o `[trufflehog] enabled = true` in .tcv.toml) e mai per un
progetto non fidato. Nel report va solo cio' che funziona ancora, come critical: un segreto attivo va
revocato subito. Il valore del segreto non entra mai nel report (ne' `Raw` ne' `Redacted`).
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from tcv.config import Config
from tcv.context import DEFAULT_EXCLUDED_DIRS, ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.runner import first_line, run, which
from tcv.tools.base import Tool, ToolFailure
from tcv.lingua import M_, N_, tr


def _escludi(ctx: ProjectContext, cfg: Config, workdir: Path) -> Path:
    """Il file di espressioni regolari dei percorsi da saltare (le cartelle escluse da TCV e da .tcv.toml)."""
    righe = [rf"(^|[\\/]){re.escape(d)}[\\/]" for d in sorted(DEFAULT_EXCLUDED_DIRS)]
    for e in cfg.exclude:
        righe.append(r"^(\.[\\/])?" + re.escape(e.rstrip("/")).replace(r"\*", ".*") + r"($|[\\/])")
    file = workdir / "escludi.txt"
    file.write_text("\n".join(righe) + "\n", encoding="utf-8")
    return file


def _posizione(r: dict, ctx: ProjectContext) -> tuple[str | None, int | None, str]:
    """File, riga e commit (primi 8 caratteri) di un segreto trovato da trufflehog."""
    fonte = (r.get("SourceMetadata") or {}).get("Data") or {}
    dove: Any = (fonte.get("Git") or fonte.get("Filesystem") or next(iter(fonte.values()), {})) if fonte else {}
    if not isinstance(dove, dict):
        return None, None, ""
    percorso = ctx.rel(str(dove["file"])) if dove.get("file") else None
    riga = dove.get("line")
    return percorso, riga if isinstance(riga, int) and riga > 0 else None, str(dove.get("commit") or "")[:8]


def _messaggio(servizio: str, commit: str, guida: str) -> str:
    poi = (M_(", poi toglierlo anche dalla storia Git (commit {commit})", commit=commit) if commit
           else M_(", poi toglierlo dal file"))
    come = M_(". Come si revoca: {guida}", guida=guida) if guida.startswith("https://") else ""
    return M_("{servizio}: il segreto funziona ancora (verificato chiedendolo al servizio): va revocato subito"
              "{poi}{come}", servizio=servizio, poi=poi, come=come)


def parse(testo: str, ctx: ProjectContext) -> list[Finding]:
    """Una riga JSON per segreto. Si tengono solo quelli verificati; il valore non si copia mai."""
    out: list[Finding] = []
    visti: set[tuple] = set()
    for riga in testo.splitlines():
        try:
            r = json.loads(riga) if riga.lstrip().startswith("{") else None
        except json.JSONDecodeError:
            continue
        if not isinstance(r, dict) or r.get("Verified") is not True:
            continue
        percorso, riga_n, commit = _posizione(r, ctx)
        servizio = str(r.get("DetectorName")) if r.get("DetectorName") else M_("segreto")
        if (servizio, percorso, riga_n, commit) in visti:
            continue
        visti.add((servizio, percorso, riga_n, commit))
        guida = str((r.get("ExtraData") or {}).get("rotation_guide") or "")
        out.append(Finding(tool="trufflehog", rule_id=f"segreto-attivo-{re.sub(r'[^a-z0-9]+', '-', servizio.lower())}",
                           message=_messaggio(servizio, commit, guida), severity=Severity.CRITICAL,
                           category=Category.SECRET, path=percorso, line=riga_n, cwe=["CWE-798"], confidence="high"))
    return out


class Trufflehog(Tool):
    name = "trufflehog"
    description = (N_("Segreti verificati: chiede ai servizi se i segreti trovati funzionano ancora (solo su "
                   "richiesta: --verifica-segreti o [trufflehog] enabled = true; mai con --untrusted)"))
    executables = ("trufflehog",)
    license = "AGPL-3.0"
    install = {"any": "tcv setup --only trufflehog"}
    _enabled = False
    _untrusted = False

    def execute(self, ctx, cfg, workdir, cache=None):
        # applicable() non riceve la configurazione: prima si ricorda l'interruttore
        self._enabled, self._untrusted = cfg.trufflehog_enabled, cfg.untrusted
        return super().execute(ctx, cfg, workdir)

    def applicable(self, ctx: ProjectContext):
        if self._untrusted:
            return False, tr("progetto non fidato: la verifica manderebbe ai servizi i segreti trovati")
        if not self._enabled:
            return False, tr("spento: si accende con --verifica-segreti o [trufflehog] enabled = true (manda i segreti ai servizi)")
        return True, ""

    def version(self, exe):
        res = run([exe, "--version", "--no-update"], timeout=30)
        return first_line(res.stderr or res.stdout, 80) or None

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        if cfg.untrusted:  # doppio controllo: mai per un progetto non fidato
            raise ToolFailure(tr("progetto non fidato: verifica dei segreti non fatta"))
        comune = ["--json", "--results=verified", "--no-update", "--no-color"]
        comandi = [[exe, "filesystem", ".", *comune, f"--exclude-paths={_escludi(ctx, cfg, workdir)}"]]
        if ctx.is_git_repo and which("git"):
            comandi.append([exe, "git", ctx.root.resolve().as_uri(), *comune])
        testo = ""
        for cmd in comandi:
            res = run(cmd, cwd=ctx.root, timeout=cfg.timeout)
            if res.timed_out:
                raise ToolFailure("timeout")
            if res.returncode != 0:
                raise ToolFailure(_errore(res.stderr) or f"exit code {res.returncode}")
            testo += res.stdout + "\n"
        findings = parse(testo, ctx)
        return findings, (tr("file e storia Git: solo i segreti che funzionano ancora") if len(comandi) > 1
                          else tr("file: solo i segreti che funzionano ancora"))


def _errore(stderr: str) -> str:
    """trufflehog scrive i messaggi come righe JSON: il primo errore leggibile."""
    for riga in stderr.splitlines():
        try:
            r = json.loads(riga)
        except json.JSONDecodeError:
            if riga.strip():
                return riga.strip()[:300]
            continue
        if isinstance(r, dict) and str(r.get("level", "")).startswith("error"):
            return str(r.get("msg") or r.get("error") or riga)[:300]
    return first_line(stderr)
