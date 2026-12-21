"""Cross-platform subprocess helpers."""

from __future__ import annotations

import os
import shutil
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
        cp = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=full_env,
            stdin=subprocess.DEVNULL,
        )
        return ProcResult(cp.returncode, cp.stdout or "", cp.stderr or "")
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout if isinstance(exc.stdout, str) else ""
        err = exc.stderr if isinstance(exc.stderr, str) else ""
        return ProcResult(-1, out, err, timed_out=True)
    except OSError as exc:
        return ProcResult(-1, "", str(exc))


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
