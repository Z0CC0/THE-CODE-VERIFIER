"""Result cache: reuse a tool's findings when nothing it reads has changed.

On by default (off with `--no-cache`, `[cache] enabled = false` or `TCV_CACHE=0`). Only tools
marked `cacheable` use it: local and deterministic, no rule feeds or
vulnerability databases that update on their own.

The key covers the content of every analysed file (in a partial scan the
content of the given files, size and modification time of the others), the
tool and its version, the settings that change its output and the version of
THE CODE VERIFIER. The files TCV itself writes into the project (history,
verdicts, events: context.di_stato) are not part of it, so a scan does not
change the key of the next one.
The cache lives outside the project, so a scan never writes into the code it
analyses, and a cached result never leaves the computer.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
import threading
import time
from pathlib import Path

from tcv import __version__
from tcv.context import ProjectContext
from tcv.lingua import tr

from tcv.models import Finding

SCHEMA = 1
MAX_ENTRY_BYTES = 50 * 1024 * 1024
MAX_HASHED_FILE = 5 * 1024 * 1024  # bigger files: size and modification time only
_ENTRY = re.compile(r"[0-9a-f]{64}\.json")


def default_cache_dir() -> Path:
    from tcv import luoghi
    return luoghi.cache()


def project_fingerprint(ctx: ProjectContext, extra: dict | None = None, contenuto: set[str] | None = None) -> str:
    """Hash of the analysed files (names and content) plus the project settings.

    `contenuto`: only these files are read; for the others size and modification time are enough (a partial scan,
    where reading the whole project would cost more than the scan itself: any edit changes the modification time)."""
    digest = hashlib.sha256()
    digest.update(json.dumps(extra or {}, sort_keys=True, default=str).encode())
    for rel in ctx.files:
        path = ctx.root / rel
        try:
            info = path.stat()
        except OSError:
            continue
        digest.update(b"F\0" + rel.encode("utf-8", "surrogateescape") + b"\0")
        digest.update(f"{info.st_size}\0".encode())
        if info.st_size > MAX_HASHED_FILE or (contenuto is not None and rel not in contenuto):
            digest.update(f"{info.st_mtime_ns}\0".encode())
            continue
        try:
            with path.open("rb") as fh:
                for block in iter(lambda: fh.read(1024 * 1024), b""):
                    digest.update(block)
        except OSError:
            digest.update(b"?")
    return digest.hexdigest()


def _da_tenere(f: Finding) -> dict:
    """Come nel report, piu' la regione: senza, il triage di una scansione ripresa dalla cache deciderebbe altro."""
    return {**f.to_dict(), "regione": f.regione} if f.regione else f.to_dict()


class ResultCache:
    def __init__(self, directory: Path, ttl_hours: float, project_hash: str):
        self.directory = directory
        self.ttl = ttl_hours * 3600
        self.project_hash = project_hash
        self.hits = 0
        self._pulita = False  # le voci scadute si cancellano una volta per scansione, non a ogni strumento
        self._lucchetto = threading.Lock()

    @classmethod
    def open(cls, ctx: ProjectContext, cfg) -> "ResultCache":
        directory = Path(cfg.cache_dir).expanduser() if cfg.cache_dir else default_cache_dir()
        if not directory.is_absolute():
            directory = ctx.root / directory
        directory = directory.resolve()
        root = ctx.root.resolve()
        if directory == root or root in directory.parents:
            raise ValueError(tr("[cache].directory deve stare fuori dal progetto analizzato"))
        settings = {"exclude": cfg.exclude, "suppress": len(cfg.suppressions)}
        if ctx.changed is not None:
            # Scansione parziale (--files, --changed, --staged): molti strumenti leggono solo ctx.scan_files, e i
            # loro risultati non valgono per la scansione completa ne' per un altro elenco di file. Si legge il
            # contenuto dei soli file dati: degli altri bastano dimensione e data di modifica.
            settings["parziale"] = sorted(ctx.changed)
            return cls(directory, cfg.cache_ttl_hours, project_fingerprint(ctx, settings, set(ctx.changed)))
        return cls(directory, cfg.cache_ttl_hours, project_fingerprint(ctx, settings))

    def key(self, tool: str, version: str | None, exe: str, options: dict) -> str:
        data = {"tcv": __version__, "tool": tool, "version": version, "exe": exe,
                "options": options, "project": self.project_hash}
        return hashlib.sha256(json.dumps(data, sort_keys=True, default=str).encode()).hexdigest()

    def _path(self, key: str) -> Path:
        return self.directory / f"{key}.json"

    def get(self, key: str) -> tuple[list[Finding], str] | None:
        path = self._path(key)
        try:
            info = path.lstat()
        except OSError:
            return None
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_ENTRY_BYTES:
            return None
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            if payload.get("schema") != SCHEMA or payload.get("key") != key:
                return None
            saved = float(payload["saved_at"])
            if saved > time.time() + 60 or time.time() - saved >= self.ttl:
                return None
            findings = [Finding.from_dict(d) for d in payload["findings"]]
        except (OSError, ValueError, KeyError, TypeError):
            return None  # a broken entry is a miss, never an error
        self.hits += 1
        return findings, str(payload.get("detail", ""))

    def put(self, key: str, findings: list[Finding], detail: str) -> None:
        try:
            if self.directory.is_symlink():
                return
            self.directory.mkdir(parents=True, exist_ok=True)
            with self._lucchetto:
                if not self._pulita:
                    self._pulita = True
                    self._prune()
            text = json.dumps({"schema": SCHEMA, "key": key, "saved_at": time.time(),
                               "detail": detail, "findings": [_da_tenere(f) for f in findings]},
                              ensure_ascii=False)
            if len(text.encode("utf-8")) > MAX_ENTRY_BYTES:
                return
            fd, tmp = tempfile.mkstemp(dir=self.directory, prefix=".tcv-", suffix=".tmp")
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(text)
            os.replace(tmp, self._path(key))
        except OSError:
            pass  # the cache is an optimisation: never fail a scan because of it

    def _prune(self) -> None:
        cutoff = time.time() - self.ttl
        for path in self.directory.iterdir():
            if not _ENTRY.fullmatch(path.name):
                continue
            try:
                if path.lstat().st_mtime < cutoff:
                    path.unlink()
            except OSError:
                continue
