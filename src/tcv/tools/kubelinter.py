"""kube-linter (stackrox): i manifest Kubernetes e i chart Helm controllati prima di mandarli nel cluster.

Container privilegiati o che possono diventarlo, che condividono rete, processi o IPC del nodo, che montano
docker.sock o cartelle di sistema, che girano come root; permessi RBAC troppo larghi; segreti nelle variabili
d'ambiente; immagini senza versione; risorse e controlli di salute mancanti. Parte solo se il progetto ha
manifest Kubernetes o un `Chart.yaml`. I chart Helm vengono disegnati da kube-linter stesso (senza Helm).
"""

from __future__ import annotations

import json
from pathlib import Path, PurePosixPath

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.runner import first_line, run
from tcv.tools.base import Tool, ToolFailure
from tcv.lingua import N_, tr

_ALTI = {"privileged-container", "privilege-escalation-container", "host-network", "host-pid", "host-ipc",
         "docker-sock", "sensitive-host-mounts", "writable-host-mount", "cluster-admin-role-binding",
         "access-to-secrets", "access-to-create-pods", "wildcard-in-rules", "env-var-secret", "unsafe-sysctls",
         "unsafe-proc-mount", "scc-deny-privileged-container"}
_MEDI = {"run-as-non-root", "no-read-only-root-fs", "latest-tag", "privileged-ports", "ssh-port",
         "read-secret-from-env-var", "drop-net-raw-capability", "default-service-account", "exposed-services",
         "non-isolated-pod"}
_DIFETTI = {"dangling-service", "dangling-ingress", "dangling-horizontalpodautoscaler", "dangling-networkpolicy",
            "dangling-networkpolicypeer-podselector", "dangling-servicemonitor", "mismatching-selector",
            "duplicate-env-var", "invalid-target-ports", "liveness-port", "readiness-port", "startup-port",
            "non-existent-service-account", "env-value-from", "deprecated-service-account-field",
            "no-extensions-v1beta", "pdb-max-unavailable", "pdb-min-available", "schema-validation"}


def _percorso(ctx: ProjectContext, assoluto: str, chart: list[str]) -> str | None:
    """kube-linter disegna un chart in <cartella del chart>/<nome del chart>/templates/...: si toglie il nome."""
    rel = ctx.rel(assoluto)
    if not rel or (ctx.root / rel).is_file():
        return rel
    for cartella in chart:
        prefisso = f"{cartella}/" if cartella else ""
        if rel.startswith(prefisso):
            resto = PurePosixPath(rel[len(prefisso):]).parts
            if len(resto) > 1 and (ctx.root / prefisso / PurePosixPath(*resto[1:])).is_file():
                return prefisso + PurePosixPath(*resto[1:]).as_posix()
    return rel


def _voce(r: dict, ctx: ProjectContext, chart: list[str]) -> Finding:
    regola = str(r.get("Check") or "?")
    oggetto = r.get("Object") or {}
    k8s = oggetto.get("K8sObject") or {}
    tipo = (k8s.get("GroupVersionKind") or {}).get("Kind") or ""
    nome = f"{tipo} {k8s['Name']}".strip() if k8s.get("Name") else tipo
    msg = str((r.get("Diagnostic") or {}).get("Message") or regola)
    rimedio = str(r.get("Remediation") or "")
    if regola in _ALTI:
        gravita, categoria = Severity.HIGH, Category.SECURITY
    elif regola in _MEDI:
        gravita, categoria = Severity.MEDIUM, Category.SECURITY
    else:
        gravita, categoria = Severity.LOW, Category.BUG if regola in _DIFETTI else Category.QUALITY
    return Finding(tool="kube-linter", rule_id=regola,
                   message=(f"{nome}: " if nome else "") + msg + (f" - {rimedio}" if rimedio else ""),
                   severity=gravita, category=categoria,
                   path=_percorso(ctx, str((oggetto.get("Metadata") or {}).get("FilePath") or ""), chart),
                   cwe=["CWE-250"] if regola in _ALTI else [])


def parse(testo: str, ctx: ProjectContext) -> list[Finding]:
    try:
        dati = json.loads(testo or "{}")
    except json.JSONDecodeError as exc:
        raise ToolFailure(tr("output non JSON: {errore}", errore=exc)) from exc
    chart = sorted({str(PurePosixPath(f).parent) if "/" in f else "" for f in ctx.iac.get("helm", [])},
                   key=len, reverse=True)
    return [_voce(r, ctx, chart) for r in dati.get("Reports") or [] if isinstance(r, dict)]


class KubeLinter(Tool):
    name = "kube-linter"
    description = (N_("Manifest Kubernetes e chart Helm: container privilegiati o come root, rete e processi del "
                   "nodo condivisi, docker.sock montato, RBAC troppo larghi, segreti nelle variabili, risorse"))
    executables = ("kube-linter",)
    version_args = ("version",)
    cacheable = True
    license = "Apache-2.0"
    install = {"any": "tcv setup --only kube-linter"}

    def _bersagli(self, ctx: ProjectContext) -> list[str]:
        chart = {str(PurePosixPath(f).parent) for f in ctx.iac.get("helm", [])}
        manifest = [f for f in ctx.iac.get("kubernetes", [])
                    if not any(c == "." or f.startswith(c + "/") for c in chart)]
        return sorted(chart) + manifest

    def applicable(self, ctx: ProjectContext):
        return bool(self._bersagli(ctx)), tr("nessun manifest Kubernetes ne' chart Helm")

    def relevant(self, ctx: ProjectContext) -> bool:
        return ctx.touches(ctx.iac.get("kubernetes", []) + [f for f in ctx.files if any(
            f.startswith(str(PurePosixPath(c).parent) + "/") for c in ctx.iac.get("helm", []))])

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        bersagli = self._bersagli(ctx)
        uscita = workdir / "kube-linter.json"
        cmd = [exe, "lint", "--format", "json", "--output", str(uscita), "--with-color=false",
               *bersagli]
        res = run(cmd, cwd=ctx.root, timeout=min(cfg.timeout, 900))
        if res.timed_out:
            raise ToolFailure("timeout")
        # 0 nessun problema, 1 problemi trovati; altro (o niente file) = kube-linter non e' riuscito
        if res.returncode not in (0, 1) or not uscita.is_file():
            raise ToolFailure(first_line(res.stderr) or first_line(res.stdout) or f"exit code {res.returncode}")
        n_chart = len({str(PurePosixPath(f).parent) for f in ctx.iac.get("helm", [])})
        return parse(uscita.read_text(encoding="utf-8"), ctx), (
            f"{len(bersagli) - n_chart} manifest" + (f", {n_chart} chart Helm" if n_chart else ""))
