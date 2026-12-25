"""Dependency inventory: read manifests and lockfiles, find licenses.

Supported: requirements*.txt, pyproject.toml ([project] dependencies),
poetry.lock, uv.lock, Pipfile.lock, package-lock.json, Cargo.lock, go.mod.
"""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from tcv.context import ProjectContext
from tcv.letture import leggi_come_testo
from tcv.lingua import tr

from tcv.runner import run


@dataclass
class Dependency:
    name: str
    version: str | None
    ecosystem: str          # pypi, npm, cargo, golang
    source: str             # manifest/lockfile it was read from
    licenses: list[str] = field(default_factory=list)
    direct: bool = True

    @property
    def key(self) -> tuple[str, str]:
        return (self.ecosystem, normalise(self.name, self.ecosystem))

    @property
    def purl(self) -> str:
        v = f"@{self.version}" if self.version else ""
        return f"pkg:{self.ecosystem}/{self.name}{v}"


def normalise(name: str, ecosystem: str) -> str:
    if ecosystem == "pypi":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name.lower()


_REQ_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:(==|===|>=|<=|~=|>|<|!=)\s*([^\s,;#]+))?")


def parse_requirement(line: str) -> tuple[str, str | None] | None:
    line = line.split("#")[0].strip()
    if not line or line.startswith(("-", "git+", "http")) or "://" in line:
        return None
    m = _REQ_RE.match(line)
    if not m:
        return None
    version = m.group(3) if m.group(2) in ("==", "===") else None
    return m.group(1), version


def _read(ctx: ProjectContext, rel: str) -> str:
    return leggi_come_testo(ctx.root / rel)


def _da_requirements(testo: str, rel: str):
    for line in testo.splitlines():
        r = parse_requirement(line)
        if r:
            yield Dependency(r[0], r[1], "pypi", rel)


def _da_pyproject(testo: str, rel: str):
    data = tomllib.loads(testo)
    for spec in (data.get("project") or {}).get("dependencies", []):
        r = parse_requirement(spec)
        if r:
            yield Dependency(r[0], r[1], "pypi", rel)


def _da_lock_python(testo: str, rel: str):
    for p in tomllib.loads(testo).get("package", []):
        yield Dependency(p["name"], p.get("version"), "pypi", rel, direct=False)


def _da_pipfile_lock(testo: str, rel: str):
    data = json.loads(testo)
    for section in ("default", "develop"):
        for pkg, info in (data.get(section) or {}).items():
            yield Dependency(pkg, (info.get("version") or "").lstrip("=") or None, "pypi", rel, direct=False)


def _da_package_lock(testo: str, rel: str):
    data = json.loads(testo)
    for path, info in (data.get("packages") or {}).items():
        if not path or "node_modules/" not in path:
            continue
        pkg = path.rsplit("node_modules/", 1)[1]
        lic = info.get("license")
        yield Dependency(pkg, info.get("version"), "npm", rel,
                         [lic] if isinstance(lic, str) else [], direct=not info.get("dev", False))


def _da_pnpm_lock(testo: str, rel: str):
    from tcv.catene import _pnpm
    grafo, dirette = _pnpm(testo)
    for nodo in sorted(set(grafo) | {x for figli in grafo.values() for x in figli}):
        pkg, _, ver = nodo.rpartition("@")
        if pkg:
            yield Dependency(pkg, ver, "npm", rel, direct=nodo in dirette)


def _da_cargo_lock(testo: str, rel: str):
    for p in tomllib.loads(testo).get("package", []):
        if "source" in p:  # skip the workspace's own crates
            yield Dependency(p["name"], p.get("version"), "cargo", rel, direct=False)


def _da_go_mod(testo: str, rel: str):
    for m in re.finditer(r"^\s*(?:require\s+)?([\w.\-/]+\.[\w.\-/]+)\s+(v[\w.\-+]+)", testo, re.M):
        yield Dependency(m.group(1), m.group(2), "golang", rel)


_LETTORI = {"pyproject.toml": _da_pyproject, "poetry.lock": _da_lock_python, "uv.lock": _da_lock_python,
            "Pipfile.lock": _da_pipfile_lock, "package-lock.json": _da_package_lock, "pnpm-lock.yaml": _da_pnpm_lock,
            "Cargo.lock": _da_cargo_lock, "go.mod": _da_go_mod}


def _lettore(name: str):
    """Come leggere le dipendenze da un file con questo nome, o None se non e' un manifest o un lockfile."""
    if name.startswith("requirements") and name.endswith(".txt"):
        return _da_requirements
    return _LETTORI.get(name)


def _aggiungi(deps: dict[tuple, Dependency], d: Dependency) -> None:
    cur = deps.get(d.key)
    if cur is None:
        deps[d.key] = d
        return
    # lockfiles carry exact versions: prefer them over manifests
    keep, other = (d, cur) if (d.version and not cur.version) else (cur, d)
    keep.direct = keep.direct or other.direct
    keep.licenses = keep.licenses or other.licenses
    deps[d.key] = keep


def collect(ctx: ProjectContext) -> list[Dependency]:
    deps: dict[tuple, Dependency] = {}
    for rel in ctx.files:
        lettore = _lettore(PurePosixPath(rel).name)
        if lettore is None:
            continue
        try:
            for d in lettore(_read(ctx, rel), rel):
                _aggiungi(deps, d)
        except (ValueError, KeyError, tomllib.TOMLDecodeError, OSError):
            continue
    return sorted(deps.values(), key=lambda d: (d.ecosystem, d.key[1]))


# --------------------------------------------------------------- licenses
_PY_LICENSES = r"""
import json, sys
from importlib import metadata
out = {}
for dist in metadata.distributions():
    md = dist.metadata
    name = md.get("Name")
    if not name:
        continue
    lic = md.get("License-Expression") or ""
    if not lic:
        raw = (md.get("License") or "").strip()
        if raw and len(raw) < 80 and "\n" not in raw:
            lic = raw
    classifiers = [c.split(" :: ")[-1] for c in (md.get_all("Classifier") or [])
                   if c.startswith("License ::")]
    out[name.lower().replace("_", "-").replace(".", "-")] = [x for x in [lic, *classifiers] if x]
print(json.dumps(out))
"""


def _licenze_python(py: list[Dependency], ctx: ProjectContext, python: str) -> int:
    """Le licenze dei pacchetti installati nel Python del progetto; restituisce quanti non ci sono."""
    res = run([python, "-c", _PY_LICENSES], cwd=ctx.root, timeout=120)
    try:
        installed = json.loads(res.stdout or "{}")
    except json.JSONDecodeError:
        installed = {}
    missing = 0
    for d in py:
        lic = installed.get(d.key[1])
        if lic:
            d.licenses = sorted(set(lic))
        else:
            missing += 1
    return missing


def fill_licenses(deps: list[Dependency], ctx: ProjectContext, python: str) -> list[str]:
    """Add license info from installed packages. Returns notes about what was not possible."""
    notes = []
    py = [d for d in deps if d.ecosystem == "pypi" and not d.licenses]
    if py:
        missing = _licenze_python(py, ctx, python)
        if missing:
            notes.append(tr("{n} pacchetti Python non installati in {python}: licenza sconosciuta", n=missing, python=python))
    nm = ctx.root / "node_modules"
    for d in deps:
        if d.ecosystem == "npm" and not d.licenses and nm.is_dir():
            pj = nm / d.name / "package.json"
            try:
                lic = json.loads(pj.read_text(encoding="utf-8")).get("license")
                if isinstance(lic, str):
                    d.licenses = [lic]
            except (OSError, json.JSONDecodeError):
                pass
    return notes


def fill_licenses_online(deps: list[Dependency]) -> int:
    """Licenze da deps.dev per i pacchetti che non le hanno ancora. Restituisce quanti ne ha completati."""
    from tcv import depsdev
    senza = [d for d in deps if not d.licenses and d.version and d.ecosystem in depsdev.SISTEMI]
    if not senza:
        return 0
    info = depsdev.informazioni([(d.ecosystem, d.name, d.version or "") for d in senza])
    fatti = 0
    for d in senza:
        voce = info.get(depsdev.chiave(d.ecosystem, d.name, d.version or ""))
        if voce and voce.get("licenses"):
            d.licenses = list(voce["licenses"])
            fatti += 1
    return fatti


# SPDX-ish markers. Order matters: AGPL before GPL, LGPL before GPL.
_COPYLEFT = [
    ("agpl", "AGPL", "strong"), ("affero", "AGPL", "strong"),
    ("lgpl", "LGPL", "weak"), ("lesser general public", "LGPL", "weak"),
    ("gpl", "GPL", "strong"), ("general public license", "GPL", "strong"),
    ("mpl", "MPL", "weak"), ("mozilla public", "MPL", "weak"),
    ("epl", "EPL", "weak"), ("eclipse public", "EPL", "weak"),
    ("sspl", "SSPL", "strong"), ("cc-by-nc", "CC-BY-NC", "noncommercial"),
    ("non-commercial", "non commerciale", "noncommercial"),
]


def classify_license(licenses: list[str]) -> tuple[str, str] | None:
    """Return (family, kind) for copyleft / non-commercial licenses, else None.

    When a package offers several licenses (e.g. "MIT OR GPL-3.0"), a
    permissive option wins."""
    text = " | ".join(licenses).lower()
    if not text:
        return None
    if " or " in text and any(p in text for p in ("mit", "apache", "bsd", "isc")):
        return None
    for marker, family, kind in _COPYLEFT:
        if re.search(rf"\b{re.escape(marker)}", text):
            return family, kind
    return None


# ---------------------------------------------------------------- typosquat
POPULAR = {
    "pypi": ["requests", "numpy", "pandas", "urllib3", "setuptools", "certifi", "idna", "boto3",
             "botocore", "python-dateutil", "pyyaml", "six", "typing-extensions", "cryptography",
             "charset-normalizer", "packaging", "jinja2", "pydantic", "attrs", "click", "flask",
             "django", "fastapi", "sqlalchemy", "scipy", "matplotlib", "pillow", "pytest",
             "aiohttp", "websockets", "httpx", "beautifulsoup4", "lxml", "selenium", "tqdm",
             "colorama", "psutil", "pyjwt", "paramiko", "redis", "pymongo", "psycopg2",
             "openai", "torch", "tensorflow", "scikit-learn", "ccxt", "metatrader5",
             "yfinance", "ta-lib", "python-binance", "websocket-client", "pytz", "tzdata",
             "requests-oauthlib", "protobuf", "grpcio", "rich", "loguru", "orjson", "ujson",
             "pip", "wheel", "virtualenv", "poetry", "black", "ruff", "mypy", "pylint", "flake8", "isort",
             "uvicorn", "gunicorn", "celery", "kombu", "jsonschema", "markupsafe", "werkzeug", "itsdangerous",
             "pyopenssl", "keyring", "docutils", "sphinx", "pyparsing", "toml", "tomli", "filelock",
             "platformdirs", "anyio", "sniffio", "h11", "httpcore", "multidict", "yarl", "frozenlist",
             "aiosignal", "async-timeout", "greenlet", "playwright", "pyinstaller", "pywin32", "pyautogui",
             "pynput", "keyboard", "mouse", "discord.py", "python-telegram-bot", "telethon", "pyrogram",
             "anthropic", "langchain", "transformers", "huggingface-hub", "tokenizers", "safetensors",
             "pyarrow", "polars", "numba", "opencv-python", "imageio", "moviepy", "ffmpeg-python",
             "streamlit", "gradio", "dash", "plotly", "seaborn", "statsmodels", "xgboost", "lightgbm"],
    "npm": ["react", "react-dom", "lodash", "express", "axios", "chalk", "commander", "debug",
            "typescript", "webpack", "vite", "electron", "next", "vue", "moment", "dayjs",
            "uuid", "dotenv", "ws", "socket.io", "jsonwebtoken", "bcrypt", "mongoose", "pg",
            "redis", "eslint", "prettier", "jest", "mocha", "cross-env", "node-fetch", "yargs",
            "tslib", "rxjs", "zod", "date-fns", "classnames", "clsx", "tailwindcss", "postcss", "autoprefixer",
            "sass", "less", "babel-loader", "@babel/core", "core-js", "regenerator-runtime", "semver", "glob",
            "minimist", "mkdirp", "rimraf", "fs-extra", "chokidar", "nodemon", "concurrently", "esbuild",
            "rollup", "vitest", "playwright", "puppeteer", "cheerio", "jsdom", "sharp", "multer", "cors",
            "body-parser", "cookie-parser", "helmet", "morgan", "passport", "bcryptjs", "nanoid", "qs",
            "react-router", "react-router-dom", "redux", "@reduxjs/toolkit", "zustand", "immer", "swr",
            "@tanstack/react-query", "three", "chart.js", "d3", "electron-builder", "electron-updater",
            "discord.js", "telegraf", "node-telegram-bot-api", "openai", "@anthropic-ai/sdk", "ccxt",
            "ethers", "web3", "dotenv-expand", "inquirer", "ora", "boxen", "figlet", "colors", "kleur"],
}


def _distance(a: str, b: str) -> int:
    if abs(len(a) - len(b)) > 1:
        return 2
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def typosquat_of(dep: Dependency) -> str | None:
    """Popular package this name is one edit away from (and not equal to)."""
    name = dep.key[1]
    for pop in POPULAR.get(dep.ecosystem, []):
        pop_n = normalise(pop, dep.ecosystem)
        if name != pop_n and len(name) >= 4 and _distance(name, pop_n) == 1:
            return pop
    return None


# ------------------------------------------------------------------- SBOM
def to_cyclonedx(deps: list[Dependency], project_name: str, version: str, timestamp: str) -> dict:
    components = []
    for d in deps:
        comp = {"type": "library", "name": d.name, "purl": d.purl,
                "properties": [{"name": "tcv:source", "value": d.source},
                               {"name": "tcv:direct", "value": str(d.direct).lower()}]}
        if d.version:
            comp["version"] = d.version
        if d.licenses:
            comp["licenses"] = [{"license": {"name": lic}} for lic in d.licenses]
        components.append(comp)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {"components": [{"type": "application", "name": "THE CODE VERIFIER",
                                      "version": version}]},
            "component": {"type": "application", "name": project_name},
        },
        "components": components,
    }


def write_sbom(path: Path, deps: list[Dependency], project_name: str, version: str,
               timestamp: str) -> Path:
    path.write_text(json.dumps(to_cyclonedx(deps, project_name, version, timestamp), indent=2,
                               ensure_ascii=False), encoding="utf-8")
    return path
