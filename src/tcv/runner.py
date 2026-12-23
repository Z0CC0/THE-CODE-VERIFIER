"""Cross-platform subprocess helpers."""

from __future__ import annotations

import os
import shutil
import sys
import subprocess  # tcv: ignore[B404] serve a lanciare gli scanner; mai con shell=True
import sysconfig
from dataclasses import dataclass
from pathlib import Path


@dataclass
class ProcResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


def python_script_dirs() -> list[str]:
    """Folders where pip puts executables for the running Python.

    They are often not on PATH: virtual environment not activated, or Python
    installed on Windows without "Add Python to PATH".
    """
    dirs = [sysconfig.get_path("scripts"),
            sysconfig.get_path("scripts", sysconfig.get_preferred_scheme("user"))]
    return [d for d in dict.fromkeys(dirs) if d and os.path.isdir(d)]


def which(*names: str) -> str | None:
    """Return the first executable found on PATH, then among pip's scripts.

    shutil.which already handles Windows extensions (.exe, .cmd, .bat).
    """
    for name in names:
        found = shutil.which(name)
        if found:
            return found
        for folder in python_script_dirs():
            found = shutil.which(name, path=folder)
            if found:
                return found
    from tcv.download import find  # strumenti scaricati da TCV stesso (tcv setup)

    for name in names:
        found = find(name)
        if found:
            return found
    return None


def run(cmd: list[str], cwd: Path | None = None, timeout: int = 900,
        env: dict | None = None) -> ProcResult:
    full_env = os.environ.copy()
    # Make tools print UTF-8 on Windows consoles too.
    full_env.setdefault("PYTHONIOENCODING", "utf-8")
    full_env.setdefault("NO_COLOR", "1")
    if env:
        full_env.update(env)
    try:
        # tcv: ignore[B603] comando come lista di argomenti, senza shell
        proc = subprocess.Popen(
            cmd,
            cwd=str(cwd) if cwd else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=full_env,
            stdin=subprocess.DEVNULL,
            start_new_session=os.name != "nt",  # un gruppo di processi suo: allo scadere si ferma tutto
        )
    except OSError as exc:
        return ProcResult(-1, "", str(exc))
    try:
        out, err = proc.communicate(timeout=timeout)
        return ProcResult(proc.returncode, out or "", err or "")
    except subprocess.TimeoutExpired:
        _ferma_tutto(proc)
        try:
            out, err = proc.communicate(timeout=30)
        except subprocess.TimeoutExpired:
            out = err = ""
        return ProcResult(-1, out or "", err or "", timed_out=True)
    except BaseException:  # Ctrl+C o un errore: nessun processo resta acceso
        _ferma_tutto(proc)
        raise


def _ferma_tutto(proc: subprocess.Popen) -> None:
    """Ferma il processo e i suoi figli. Serve per i programmi che ne lanciano altri (gli eseguibili PyInstaller
    come capa ripartono in un processo figlio): fermare solo il primo lascerebbe acceso il figlio, che tiene
    aperte le uscite e fa aspettare TCV per sempre."""
    if proc.poll() is not None:
        return
    if sys.platform == "win32":
        taskkill = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "taskkill.exe")
        # tcv: ignore[B603] percorso e argomenti fissi
        subprocess.run([taskkill, "/T", "/F", "/PID", str(proc.pid)], capture_output=True, timeout=60, check=False)
    else:
        import signal
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
    if proc.poll() is None:
        proc.kill()


def safe_arg(value: object, what: str = "valore") -> str:
    """Check a value from the configuration before it becomes a command-line
    argument: a value starting with '-' would be read by the tool as an option."""
    s = str(value)
    if not s or "\x00" in s:
        raise ValueError(f"{what}: valore vuoto o con caratteri non validi")
    if s.startswith("-"):
        raise ValueError(f"{what}: {s!r} non puo' cominciare con '-'")
    return s


def first_line(text: str, limit: int = 300) -> str:
    for line in text.splitlines():
        line = line.strip()
        if line:
            return line[:limit]
    return ""
