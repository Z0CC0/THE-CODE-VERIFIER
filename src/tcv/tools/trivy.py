from __future__ import annotations

import json
from pathlib import Path

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.runner import first_line, run
from tcv.tools.base import Tool, ToolFailure


class Trivy(Tool):
    name = "trivy"
    description = "Vulnerabilita' note nelle dipendenze (SCA)"
    executables = ("trivy",)
    install = {
        "windows": "winget install AquaSecurity.Trivy",
        "macos": "brew install trivy",
        "linux": "https://trivy.dev (pacchetti apt/rpm o binario)",
    }

    def relevant(self, ctx):
        from tcv.tools.extra import dependency_files
        return ctx.touches(dependency_files(ctx) + [f for files in ctx.iac.values() for f in files])

    def _misconfig(self, ctx: ProjectContext, cfg: Config) -> bool:
        """Infrastructure checks: on request, or to fill the gap when checkov is missing."""
        if cfg.trivy_misconfig != "auto":
            return cfg.trivy_misconfig == "on"
        if not ctx.iac:
            return False
        from tcv.tools.extra import Checkov
        return Checkov().executable() is None

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        out_file = workdir / "trivy.json"
        misconfig = self._misconfig(ctx, cfg)
        cmd = [exe, "fs", "--scanners", "vuln,misconfig" if misconfig else "vuln", "--format", "json",
               "--output", str(out_file), "--quiet"]
        for e in cfg.exclude:
            cmd += ["--skip-dirs", e.rstrip("/")]
        cmd.append(".")
        res = run(cmd, cwd=ctx.root, timeout=cfg.timeout)
        if res.timed_out:
            raise ToolFailure("timeout")
        if res.returncode != 0 or not out_file.exists():
            raise ToolFailure(first_line(res.stderr) or f"exit code {res.returncode}")
        detail = "anche infrastruttura (checkov non installato)" if misconfig and cfg.trivy_misconfig == "auto"             else ("anche infrastruttura" if misconfig else "")
        return parse(out_file.read_text(encoding="utf-8"), ctx), detail


def _prima_dopo(fixed: str | None, installed: str | None) -> str | None:
    """trivy elenca le versioni corrette di piu' linee ("1.26.19, 2.2.2"): la prima dopo quella installata."""
    from tcv.correzioni_dipendenze import numeri

    scelte = [x.strip() for x in (fixed or "").split(",") if x.strip()]
    dopo = [x for x in scelte if numeri(x) > numeri(installed or "")]
    return min(dopo, key=numeri) if dopo else (scelte[0] if scelte else None)


def parse(text: str, ctx: ProjectContext) -> list[Finding]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ToolFailure(f"output non JSON: {exc}") from exc
    out = []
    for result in data.get("Results") or []:
        target = ctx.rel(result.get("Target"))
        for v in result.get("Vulnerabilities") or []:
            fixed = v.get("FixedVersion")
            msg = (f"{v.get('PkgName')} {v.get('InstalledVersion')}: "
                   f"{v.get('Title') or v.get('VulnerabilityID')}")
            msg += f" (corretto in {fixed})" if fixed else " (nessuna versione corretta)"
            out.append(Finding(
                tool="trivy",
                rule_id=v.get("VulnerabilityID", "?"),
                message=msg,
                severity=Severity.parse(v.get("Severity")),
                category=Category.DEPENDENCY,
                path=target,
                cwe=[c for c in (v.get("CweIDs") or []) if str(c).startswith("CWE-")],
                package=v.get("PkgName"),
                version=v.get("InstalledVersion"),
                fixed_in=_prima_dopo(fixed, v.get("InstalledVersion")),
                aliases=list(v.get("VendorIDs") or []),
            ))
        for m in result.get("Misconfigurations") or []:
            if str(m.get("Status", "FAIL")).upper() != "FAIL":
                continue
            cause = m.get("CauseMetadata") or {}
            msg = m.get("Title") or m.get("Message") or m.get("ID", "?")
            if m.get("Resolution"):
                msg += f" - {m['Resolution']}"
            out.append(Finding(
                tool="trivy",
                rule_id=m.get("AVDID") or m.get("ID", "?"),
                message=msg,
                severity=Severity.parse(m.get("Severity")),
                category=Category.SECURITY,
                path=target,
                line=cause.get("StartLine") or None,
            ))
    return out
