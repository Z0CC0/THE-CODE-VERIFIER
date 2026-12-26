from __future__ import annotations

import json
import os
from pathlib import Path

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity, ToolRun, ToolState
from tcv.runner import first_line, run, which
from tcv.tools.base import Tool, ToolFailure
from tcv.lingua import M_, N_, tr


class Trivy(Tool):
    name = "trivy"
    description = N_("Vulnerabilita' note nelle dipendenze (SCA)")
    executables = ("trivy",)
    install = {
        "windows": "winget install AquaSecurity.Trivy",
        "macos": "brew install trivy",
        "linux": N_("https://trivy.dev (pacchetti apt/rpm o binario)"),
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
        if cfg.untrusted:
            cmd += opzioni_non_fidato(workdir)
        cmd.append(".")
        res = run(cmd, cwd=ctx.root, timeout=cfg.timeout)
        if res.timed_out:
            raise ToolFailure("timeout")
        if res.returncode != 0 or not out_file.exists():
            raise ToolFailure(first_line(res.stderr) or f"exit code {res.returncode}")
        if misconfig and cfg.trivy_misconfig == "auto":
            detail = tr("anche infrastruttura (checkov non installato)")
        else:
            detail = tr("anche infrastruttura") if misconfig else ""
        return parse(out_file.read_text(encoding="utf-8"), ctx), detail


def opzioni_non_fidato(workdir: Path) -> list[str]:
    """Con --untrusted: un file da ignorare e una configurazione di TCV, vuoti, al posto del `.trivyignore` e del
    `trivy.yaml` che trivy cerca nella cartella del progetto (potrebbero nascondere ogni vulnerabilita')."""
    from tcv.non_fidati import file_di_tcv
    return ["--ignorefile", str(file_di_tcv(workdir, "trivyignore-tcv")),
            "--config", str(file_di_tcv(workdir, "trivy-tcv.yaml", "{}\n"))]


def _prima_dopo(fixed: str | None, installed: str | None) -> str | None:
    """trivy elenca le versioni corrette di piu' linee ("1.26.19, 2.2.2"): la prima dopo quella installata."""
    from tcv.correzioni_dipendenze import numeri

    scelte = [x.strip() for x in (fixed or "").split(",") if x.strip()]
    dopo = [x for x in scelte if numeri(x) > numeri(installed or "")]
    return min(dopo, key=numeri) if dopo else (scelte[0] if scelte else None)


def _vettore(cvss) -> str | None:
    """Il vettore CVSS 3 di trivy (CVSS.nvd.V3Vector, CVSS.ghsa.V3Vector...), per sapere se l'attacco arriva dalla rete."""
    if not isinstance(cvss, dict):
        return None
    for fonte in ("ghsa", "nvd", *sorted(cvss)):
        v = (cvss.get(fonte) or {}).get("V3Vector") if isinstance(cvss.get(fonte), dict) else None
        if isinstance(v, str) and v.startswith("CVSS:"):
            return v
    return None


def parse(text: str, ctx: ProjectContext) -> list[Finding]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ToolFailure(tr("output non JSON: {errore}", errore=exc)) from exc
    out = []
    for result in data.get("Results") or []:
        target = ctx.rel(result.get("Target"))
        for v in result.get("Vulnerabilities") or []:
            fixed = v.get("FixedVersion")
            pacchetto, versione = v.get("PkgName"), v.get("InstalledVersion")
            titolo = v.get("Title") or v.get("VulnerabilityID")
            msg = (M_("{pacchetto} {versione}: {titolo} (corretto in {corretto})", pacchetto=pacchetto,
                      versione=versione, titolo=titolo, corretto=fixed) if fixed
                   else M_("{pacchetto} {versione}: {titolo} (nessuna versione corretta)", pacchetto=pacchetto,
                           versione=versione, titolo=titolo))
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
                cvss=_vettore(v.get("CVSS")),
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


# ------------------------------------------------------------ immagini Docker
def docker_assente(cosa: str) -> str:
    """Perche' Docker non si puo' usare ("" se si puo'): non installato, o installato ma spento."""
    docker = which("docker")
    if not docker:
        return tr("Docker non c'e' su questo computer: {cosa} non si puo' fare (serve Docker; installare Docker "
                  "Desktop e rilanciare)", cosa=cosa)
    res = run([docker, "info", "--format", "{{.ServerVersion}}"], timeout=60)
    if res.returncode != 0 or not res.stdout.strip():
        return tr("Docker c'e' ma non risponde (Docker Desktop non e' avviato?): {cosa} non si puo' fare", cosa=cosa)
    return ""


def parse_immagine(testo: str, immagine: str, ctx: ProjectContext) -> list[Finding]:
    """Le vulnerabilita' di un'immagine: non sono in un file del progetto, quindi niente percorso e il nome
    dell'immagine (con il pezzo dove sta il pacchetto: sistema o libreria) nel messaggio."""
    try:
        dati = json.loads(testo)
    except json.JSONDecodeError as exc:
        raise ToolFailure(tr("output non JSON: {errore}", errore=exc)) from exc
    out = []
    for result in dati.get("Results") or []:
        dove = str(result.get("Target") or "")
        for f in parse(json.dumps({"Results": [result]}), ctx):
            f.tool, f.path = "trivy-immagini", None
            f.imposta_messaggio(M_("immagine {immagine} ({dove}): {messaggio}", immagine=immagine, dove=dove,
                                   messaggio=f.testo_messaggio()) if dove and dove != immagine
                                else M_("immagine {immagine}: {messaggio}", immagine=immagine,
                                        messaggio=f.testo_messaggio()))
            out.append(f)
    return out


class TrivyImmagini(Tool):
    name = "trivy-immagini"
    description = (N_("Immagini Docker gia' costruite (trivy image): vulnerabilita' dei pacchetti dentro l'immagine; "
                   "solo per le immagini indicate ([trivy] immagini o --immagini), serve Docker"))
    executables = ("trivy",)
    install = Trivy.install
    needs = ("docker",)  # trivy legge le immagini da Docker: senza, `tcv tools` dice MISSING e non OK
    _immagini: list[str] = []

    def install_hint(self) -> str:
        if self.executable() and not which("docker"):  # trivy c'e', manca Docker
            return tr("serve Docker: installare Docker Desktop (https://www.docker.com/products/docker-desktop) e "
                      "avviarlo")
        return super().install_hint()

    def execute(self, ctx, cfg, workdir, cache=None):
        # applicable() non riceve la configurazione: prima le immagini, poi se Docker c'e' (senza: si dice e si va avanti)
        self._immagini = list(cfg.trivy_immagini)
        if self._immagini and self.name not in cfg.disable:
            motivo = docker_assente(tr("l'analisi delle immagini {elenco}", elenco=", ".join(self._immagini)))
            if motivo:
                return ToolRun(self.name, ToolState.SKIPPED, motivo)
        return super().execute(ctx, cfg, workdir)

    def applicable(self, ctx: ProjectContext):
        if not self._immagini:
            return False, tr("nessuna immagine indicata ([trivy] immagini in .tcv.toml o --immagini)")
        return True, ""

    def relevant(self, ctx: ProjectContext) -> bool:
        return True  # l'immagine non e' un file del progetto

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        out: list[Finding] = []
        errori = []
        for i, immagine in enumerate(self._immagini):
            file = workdir / f"immagine-{i}.json"
            non_fidato = opzioni_non_fidato(workdir) if cfg.untrusted else []
            res = run([exe, "image", "--image-src", "docker", "--scanners", "vuln", *non_fidato, "--format", "json",
                       "--output", str(file), "--quiet", immagine], cwd=ctx.root, timeout=cfg.timeout,
                      segreti=[k for k in os.environ if k.upper().startswith("TRIVY_")])  # registri privati
            if res.timed_out:
                errori.append(f"{immagine}: timeout")
            elif res.returncode != 0 or not file.exists():
                errori.append(f"{immagine}: {first_line(res.stderr) or f'exit code {res.returncode}'}"[:200])
            else:
                out += parse_immagine(file.read_text(encoding="utf-8"), immagine, ctx)
        if errori and len(errori) == len(self._immagini):
            raise ToolFailure("; ".join(errori))
        fatte = len(self._immagini) - len(errori)
        return out, (tr("{n} immagini analizzate", n=fatte)
                     + (tr("; non analizzate: {elenco}", elenco="; ".join(errori)) if errori else ""))
