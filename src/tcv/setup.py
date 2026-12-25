"""`tcv setup`: install missing scanners.

Tools published as executables on GitHub are downloaded by THE CODE VERIFIER
itself (tcv.download: official repository, SHA-256 checked, no administrator
rights); the others come from pip, winget or brew. Python tools with many pinned
dependencies (checkov, pyre-check) get a virtual environment of their own in the
tools folder ("pip a parte"), so they never change the environment TCV runs in. Package ids come from the
package managers' public catalogues. Nothing is installed without an explicit
confirmation (interactive prompt or --yes).
"""

from __future__ import annotations

import subprocess  # tcv: ignore[B404] avvia i gestori di pacchetti; mai con shell=True
import sys
from dataclasses import dataclass

from tcv import download
from tcv.lingua import inglese, tr
from tcv.runner import which
from tcv.tools import all_tools
from tcv.tools.base import current_os
from tcv.models import ToolState

PIP = "pip"
PIP_APARTE = "pip a parte"  # in un ambiente virtuale solo suo, nella cartella degli strumenti
WINGET = "winget"
BREW = "brew"
DOWNLOAD = "scarica"
NPM = "npm"  # npm install --global, senza eseguire gli script dei pacchetti
NPM_APARTE = "npm a parte"  # in una cartella solo sua, nella cartella degli strumenti, senza script

# tool name -> {manager: package id}
PACKAGES: dict[str, dict[str, str]] = {
    "bandit": {PIP: "bandit"},
    "ruff": {PIP: "ruff"},
    "pip-audit": {PIP: "pip-audit"},
    "checkov": {PIP_APARTE: "checkov"},
    "mypy": {PIP: "mypy"},
    "vulture": {PIP: "vulture"},
    "pysa": {PIP_APARTE: "pyre-check"},
    "gitleaks": {WINGET: "Gitleaks.Gitleaks", BREW: "gitleaks"},
    "trivy": {WINGET: "AquaSecurity.Trivy", BREW: "trivy"},
    "osv-scanner": {WINGET: "Google.OSVScanner", BREW: "osv-scanner"},
    "shellcheck": {WINGET: "koalaman.shellcheck", BREW: "shellcheck"},
    "cppcheck": {WINGET: "Cppcheck.Cppcheck", BREW: "cppcheck"},
    "golangci-lint": {WINGET: "GolangCI.golangci-lint", BREW: "golangci-lint"},
    "hadolint": {WINGET: "hadolint.hadolint", BREW: "hadolint"},
    "flawfinder": {PIP: "flawfinder"},
    "pmd": {BREW: "pmd"},
    "spotbugs": {BREW: "spotbugs"},
    "phpstan": {BREW: "phpstan"},
    "brakeman": {BREW: "brakeman"},
    # niente < nelle versioni: npm.cmd passa da cmd.exe
    "eslint": {NPM_APARTE: "eslint typescript-eslint typescript@~6.0.0 eslint-plugin-no-unsanitized@4", NPM: "eslint"},
    "tsc": {NPM_APARTE: "typescript@6"},
    "jscpd": {NPM_APARTE: "jscpd"},
    "pyright": {NPM_APARTE: "pyright"},
    "flow-js": {NPM_APARTE: "@babel/parser@7.29.21"},  # 7.x: funziona anche con Node vecchi (la 8 vuole Node 22)
}

# Preferred manager order per platform.
MANAGERS = {"windows": (PIP, PIP_APARTE, DOWNLOAD, WINGET, NPM_APARTE, NPM),
            "macos": (PIP, PIP_APARTE, DOWNLOAD, BREW, NPM_APARTE, NPM),
            "linux": (PIP, PIP_APARTE, DOWNLOAD, BREW, NPM_APARTE, NPM)}


def venv_dir(tool: str):
    return download.tools_dir() / tool / "venv"


def node_dir(tool: str):
    return download.tools_dir() / tool / "node"


def _venv_python(venv) -> str:
    return str(venv / ("Scripts/python.exe" if sys.platform.startswith("win") else "bin/python"))


@dataclass
class Step:
    tool: str
    manager: str | None
    package: str | None
    command: list[str] | None
    manual_hint: str = ""

    @property
    def automatic(self) -> bool:
        return self.command is not None


def _command(manager: str, package: str) -> list[str] | None:
    if manager == DOWNLOAD:
        return ["scarica", package]  # done by tcv.download, not by a program
    if manager == PIP:
        return [sys.executable, "-m", "pip", "install", "--upgrade", package]
    if manager == PIP_APARTE:
        return ["pip", "install", package, "in", "<ambiente>"]  # fatto da _pip_aparte, che sa la cartella
    if manager == NPM_APARTE:
        npm = which("npm")
        return [npm, "install", "--ignore-scripts", *package.split(), "in", "<cartella>"] if npm else None
    exe = which(manager)
    if not exe:
        return None
    if manager == WINGET:
        return [exe, "install", "--id", package, "--exact", "--silent",
                "--accept-package-agreements", "--accept-source-agreements"]
    if manager == BREW:
        return [exe, "install", package]
    if manager == NPM:
        return [exe, "install", "--global", "--ignore-scripts", "--no-fund", "--no-audit", package]
    return None


def plan(only: list[str] | None = None) -> list[Step]:
    """Steps for every missing tool (or only the requested ones)."""
    os_name = current_os()
    steps = []
    for tool in all_tools():
        if only and tool.name not in only:
            continue
        state, _ = tool.availability()
        da_completare = state is ToolState.OK and (only or tool.completa_sempre) and tool.da_completare()
        if state is not ToolState.MISSING and not da_completare:
            continue
        pkgs = dict(PACKAGES.get(tool.name, {}))
        if download.available(tool.name):
            fonte = download.CATALOG[tool.name]
            pkgs[DOWNLOAD] = (f"powershellgallery.com/{fonte.galleria}" if fonte.galleria
                              else f"github.com/{fonte.repo}")
        step = Step(tool.name, None, None, None, tool.install_hint())
        for manager in MANAGERS[os_name]:
            if manager in pkgs:
                cmd = _command(manager, tool.name if manager == DOWNLOAD else pkgs[manager])
                if cmd and manager == PIP_APARTE:
                    cmd[-1] = str(venv_dir(tool.name))
                if cmd and manager == NPM_APARTE:
                    cmd[-1] = str(node_dir(tool.name))
                if cmd:
                    step = Step(tool.name, manager, pkgs[manager], cmd, tool.install_hint())
                    break
        if tool.name == "pysa" and os_name == "windows":
            continue  # not supported natively
        steps.append(step)
    return steps


def come_installare(nomi: list[str]) -> tuple[list[str], dict[str, str]]:
    """Dei nomi dati (strumenti mancanti): quelli che `tcv setup` installa da solo su questo computer, e per
    gli altri come si fa a mano (SwiftLint su Windows vuole la toolchain di Swift). I nomi gia' installati o
    che qui non hanno senso (pysa su Windows) non compaiono."""
    passi = {s.tool: s for s in plan(nomi)} if nomi else {}
    auto = [n for n in nomi if n in passi and passi[n].automatic]
    mano = {n: passi[n].manual_hint for n in nomi if n in passi and not passi[n].automatic}
    return auto, mano


def _ask(question: str) -> bool:
    try:
        return input(tr("{domanda} [s/N] ", domanda=question)).strip().lower() in ("s", "si", "y", "yes")
    except EOFError:
        return False


def execute(steps: list[Step], assume_yes: bool = False, dry_run: bool = False,
            runner=None) -> dict[str, str]:
    """Run the installation steps. Returns tool -> outcome."""
    runner = runner or (lambda cmd: subprocess.run(cmd, check=False).returncode)  # tcv: ignore[B603] lista di argomenti, senza shell
    results: dict[str, str] = {}
    for s in steps:
        if not s.automatic:
            results[s.tool] = "manuale"
            continue
        shown = " ".join(s.command or [])
        if dry_run:
            results[s.tool] = f"da eseguire: {shown}"
            continue
        if not assume_yes and not _ask(tr("Installare {strumento} con {gestore} ({pacchetto})?", strumento=s.tool,
                                          gestore=s.manager, pacchetto=s.package)):
            results[s.tool] = "saltato"
            continue
        if s.manager == DOWNLOAD:
            results[s.tool] = _download(s.tool)
            continue
        if s.manager == PIP_APARTE:
            results[s.tool] = _pip_aparte(s.tool, s.package or s.tool, runner)
            continue
        if s.manager == NPM_APARTE:
            results[s.tool] = _npm_aparte(s.tool, s.package or s.tool, runner)
            continue
        print(f"\n$ {shown}", flush=True)
        code = runner(s.command)
        results[s.tool] = "installato" if code == 0 else f"errore (codice {code})"
    return results


def _pip_aparte(tool: str, package: str, runner) -> str:
    """Ambiente virtuale solo per questo strumento, poi pip install li' dentro."""
    venv = venv_dir(tool)
    for cmd in ([sys.executable, "-m", "venv", str(venv)],
                [_venv_python(venv), "-m", "pip", "install", "--upgrade", "--disable-pip-version-check", package]):
        print(f"\n$ {' '.join(cmd)}", flush=True)
        code = runner(cmd)
        if code != 0:
            return f"errore (codice {code})"
    return f"installato a parte in {venv}"


def _npm_aparte(tool: str, pacchetti: str, runner) -> str:
    """npm install in una cartella solo per questo strumento, senza eseguire gli script dei pacchetti."""
    import json as _json
    cartella = node_dir(tool)
    cartella.mkdir(parents=True, exist_ok=True)
    manifesto = cartella / "package.json"
    if not manifesto.is_file():
        manifesto.write_text(_json.dumps({"name": f"tcv-{tool}", "private": True}) + "\n", encoding="utf-8")
    npm = which("npm") or "npm"
    cmd = [npm, "install", "--prefix", str(cartella), "--ignore-scripts", "--no-fund", "--no-audit", *pacchetti.split()]
    print(f"\n$ {' '.join(cmd)}", flush=True)
    code = runner(cmd)
    return f"installato a parte in {cartella}" if code == 0 else f"errore (codice {code})"


def _download(tool: str) -> str:
    fonte = download.CATALOG[tool]
    print(tr("\nScarico {strumento} da {fonte} ...", strumento=tool,
             fonte='powershellgallery.com/' + fonte.galleria if fonte.galleria else 'github.com/' + fonte.repo),
          flush=True)
    try:
        info = download.install(tool)
    except download.DownloadError as exc:
        return f"errore: {exc}"
    return f"scaricato {info['versione']} (impronta controllata) in {info['percorso']}"


# Gli esiti di execute() restano in italiano (si confrontano: "installato", "errore..."); esito() li scrive
# nella lingua in uso, solo per mostrarli.
_ESITI = (
    (r"installato a parte in (?P<cartella>.+)", "installed separately in {cartella}"),
    (r"scaricato (?P<versione>\S+) \(impronta controllata\) in (?P<percorso>.+)",
     "downloaded {versione} (checksum verified) to {percorso}"),
    (r"errore \(codice (?P<codice>-?\d+)\)", "error (exit code {codice})"),
    (r"errore: (?P<errore>.*)", "error: {errore}"),
    (r"da eseguire: (?P<comando>.*)", "to run: {comando}"),
    (r"installato", "installed"),
    (r"manuale", "manual"),
    (r"saltato", "skipped"),
)


def esito(testo: str) -> str:
    """Un esito di execute() (o di download.install) per una persona, nella lingua in uso."""
    import re
    if not inglese():
        return testo
    for modello, inglese_ in _ESITI:
        m = re.fullmatch(modello, testo, re.S)
        if m:
            return inglese_.format(**m.groupdict())
    return testo
