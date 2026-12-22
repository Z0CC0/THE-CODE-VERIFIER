"""`tcv fix`: correzioni automatiche dei problemi che hanno una sola soluzione sicura.

- azioni GitHub non bloccate (`uses: actions/checkout@v5`) -> lo SHA del commit a cui
  il tag punta oggi, con il tag in un commento: stesso codice, ma non cambia piu' da solo;
- requisiti Python senza versione (`flask`) -> la versione installata nell'ambiente del
  progetto, se c'e' (nessuna versione inventata);
- immagini Docker Hub senza tag o con `latest` (`FROM python`, `image: postgres`) -> il
  digest dell'immagine di oggi (`python:latest@sha256:...`);
- dipendenze vulnerabili con una versione corretta nella stessa linea (vedi
  `correzioni_dipendenze`): requisiti fissati, overrides di pnpm/npm, `cargo update --precise`.

Nulla viene scritto senza conferma: prima si mostrano le modifiche. Servono la rete
(GitHub, Docker Hub) e git; cio' che non si puo' risolvere viene detto e lasciato com'e'.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
import tempfile
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from tcv import __version__
from tcv.context import ProjectContext, build_context
from tcv.runner import run, which
from tcv.tools.supplychain import is_workflow

_USES = re.compile(r"^(?P<pre>\s*-?\s*uses:\s*['\"]?)(?P<ref>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[^@\s'\"]*)?)@"
                   r"(?P<tag>[^\s'\"#]+)(?P<post>['\"]?)(?P<rest>.*)$")
_REQ = re.compile(r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?P<extras>\[[A-Za-z0-9_,.\s-]+\])?\s*(?P<marker>;.*)?$")
_FROM = re.compile(r"^(?P<pre>\s*FROM\s+(?:--\S+\s+)*)(?P<image>\S+)(?P<rest>.*)$", re.I)
_IMAGE = re.compile(r"^(?P<pre>\s*image:\s*['\"]?)(?P<image>[^\s'\"#]+)(?P<rest>['\"]?.*)$")
_SHA = re.compile(r"^[0-9a-f]{40}$")
_HUB_NAME = re.compile(r"^(?:docker\.io/)?(?P<repo>[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)?)"
                       r"(?::(?P<tag>[\w][\w.-]{0,127}))?$")


@dataclass
class Correzione:
    file: str
    riga: int
    prima: str
    dopo: str
    regola: str
    motivo: str
    comando: list[str] | None = None   # un comando da lanciare dopo i file (aggiorna un lockfile), riga 0
    cartella: str = ""                 # dove lanciarlo, relativa al progetto

    @property
    def id(self) -> str:
        chi = " ".join(self.comando) if self.comando else self.prima
        return hashlib.sha1(f"{self.file}:{self.riga}:{chi}".encode(), usedforsecurity=False).hexdigest()[:12]

    def to_dict(self) -> dict:
        d = {"id": self.id, "file": self.file, "riga": self.riga, "regola": self.regola, "prima": self.prima,
             "dopo": self.dopo, "motivo": self.motivo}
        if self.comando:
            d.update(prima="", dopo="$ " + " ".join(self.comando), comando=self.comando, cartella=self.cartella)
        elif self.riga == 0:
            d.update(prima="(file intero)", dopo="(file intero, vedi --dry-run)")
        return d


# --------------------------------------------------------------- risolutori
class Risolutori:
    """Le domande alla rete, una volta sola per valore. Si possono sostituire nei collaudi."""

    def __init__(self, root: Path):
        self.root = root
        self._sha: dict[tuple[str, str], str | None] = {}
        self._versioni: dict[str, str] | None = None
        self._digest: dict[str, str | None] = {}

    def sha_del_tag(self, repo: str, tag: str) -> str | None:
        key = (repo, tag)
        if key not in self._sha:
            self._sha[key] = _ls_remote(repo, tag)
        return self._sha[key]

    def versione_installata(self, pacchetto: str) -> str | None:
        if self._versioni is None:
            self._versioni = _installed_versions(self.root)
        return self._versioni.get(_norm(pacchetto))

    def digest_immagine(self, image: str) -> str | None:
        if image not in self._digest:
            self._digest[image] = _hub_digest(image)
        return self._digest[image]

    def vulnerabilita(self) -> list:
        """Le dipendenze vulnerabili del progetto, chieste oggi a osv-scanner, trivy e pip-audit."""
        from tcv.engine import scan
        from tcv.models import Category, Status

        res = scan(self.root, only=["osv-scanner", "trivy", "pip-audit"], cache=False)
        return [f for f in res.findings if f.category is Category.DEPENDENCY and f.status is Status.ACTIVE]


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _ls_remote(repo: str, tag: str) -> str | None:
    git = which("git")
    if not git or not re.fullmatch(r"[\w.-]+/[\w.-]+", repo) or tag.startswith("-"):
        return None
    # mai una richiesta di password: un repository privato senza credenziali da' None, non si blocca
    res = run([git, "ls-remote", f"https://github.com/{repo}.git", f"refs/tags/{tag}", f"refs/tags/{tag}^{{}}",
               f"refs/heads/{tag}"], timeout=60, env={"GIT_TERMINAL_PROMPT": "0", "GCM_INTERACTIVE": "never"})
    if res.returncode != 0:
        return None
    refs = dict(reversed(line.split("\t")) for line in res.stdout.splitlines() if "\t" in line)
    sha = refs.get(f"refs/tags/{tag}^{{}}") or refs.get(f"refs/tags/{tag}") or refs.get(f"refs/heads/{tag}")
    return sha if sha and _SHA.match(sha) else None


def _installed_versions(root: Path) -> dict[str, str]:
    """Pacchetti installati nell'ambiente virtuale del progetto (non in quello di TCV)."""
    from tcv.tools.tests_runner import project_python
    import sys

    py = project_python(root)
    if py == sys.executable:
        return {}  # nessun ambiente del progetto: meglio non indovinare
    code = ("import importlib.metadata as m, json; "
            "print(json.dumps({d.metadata['Name']: d.version for d in m.distributions() if d.metadata['Name']}))")
    res = run([py, "-c", code], cwd=root, timeout=120)
    try:
        return {_norm(k): v for k, v in json.loads(res.stdout or "{}").items()}
    except ValueError:
        return {}


def _get_json(url: str, headers: dict | None = None) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": f"the-code-verifier/{__version__}", **(headers or {})})
    with urllib.request.urlopen(req, timeout=60) as resp:  # tcv: ignore[B310] indirizzi https fissi
        return json.loads(resp.read(2_000_000))


def _hub_digest(image: str) -> str | None:
    """Digest di oggi di un'immagine Docker Hub (`python:3.12` -> `sha256:...`)."""
    m = _HUB_NAME.match(image)
    if not m:
        return None
    repo = m.group("repo") if "/" in m.group("repo") else f"library/{m.group('repo')}"
    tag = m.group("tag") or "latest"
    try:
        token = _get_json("https://auth.docker.io/token?service=registry.docker.io&scope="
                          f"repository:{repo}:pull").get("token")
        accept = ", ".join(["application/vnd.oci.image.index.v1+json",
                            "application/vnd.docker.distribution.manifest.list.v2+json",
                            "application/vnd.docker.distribution.manifest.v2+json",
                            "application/vnd.oci.image.manifest.v1+json"])
        req = urllib.request.Request(f"https://registry-1.docker.io/v2/{repo}/manifests/{tag}", method="HEAD",
                                     headers={"Authorization": f"Bearer {token}", "Accept": accept,
                                              "User-Agent": f"the-code-verifier/{__version__}"})
        with urllib.request.urlopen(req, timeout=60) as resp:  # tcv: ignore[B310] indirizzo https fisso
            digest = resp.headers.get("Docker-Content-Digest", "")
    except (OSError, ValueError):
        return None
    return digest if re.fullmatch(r"sha256:[0-9a-f]{64}", digest) else None


# --------------------------------------------------------------- proposte
def proponi(root: Path, risolutori: Risolutori | None = None, regole: set[str] | None = None,
            ctx: ProjectContext | None = None) -> tuple[list[Correzione], list[str]]:
    """Le correzioni possibili e le note su cio' che non si e' potuto correggere."""
    root = root.resolve()
    ctx = ctx or build_context(root)
    risolutori = risolutori or Risolutori(root)
    vuole = (lambda r: True) if not regole else (lambda r: r in regole)
    out: list[Correzione] = []
    note: list[str] = []
    for rel in ctx.scan_files:
        name = Path(rel).name
        if is_workflow(rel) and vuole("unpinned-action"):
            out += _azioni(rel, _righe(root / rel), risolutori, note)
        elif name.startswith("requirements") and name.endswith(".txt") and vuole("unpinned-requirement"):
            out += _requisiti(rel, _righe(root / rel), risolutori, note)
        elif (name == "Dockerfile" or name.startswith("Dockerfile.") or name.endswith(".Dockerfile")) \
                and vuole("unpinned-base-image"):
            out += _immagini(rel, _righe(root / rel), risolutori, note, _FROM, "unpinned-base-image")
        elif rel in ctx.iac.get("compose", []) and vuole("unpinned-compose-image"):
            out += _immagini(rel, _righe(root / rel), risolutori, note, _IMAGE, "unpinned-compose-image")
    if vuole("vulnerable-dependency"):
        from tcv import correzioni_dipendenze

        dip, note_dip = correzioni_dipendenze.proponi(root, risolutori.vulnerabilita(), Correzione, _righe)
        out += dip
        note += note_dip
    return out, note


def _righe(path: Path) -> list[str]:
    try:
        return path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return []


def _azioni(rel, righe, ris: Risolutori, note) -> list[Correzione]:
    out = []
    for n, riga in enumerate(righe, 1):
        m = _USES.match(riga)
        if not m or _SHA.match(m.group("tag")) or m.group("ref").startswith("./"):
            continue
        repo = "/".join(m.group("ref").split("/")[:2])
        sha = ris.sha_del_tag(repo, m.group("tag"))
        if not sha:
            note.append(f"{rel}:{n}: {m.group('ref')}@{m.group('tag')}: tag non trovato su GitHub, lasciato com'e'")
            continue
        commento = m.group("rest") if "#" in m.group("rest") else f" # {m.group('tag')}{m.group('rest')}"
        nuova = f"{m.group('pre')}{m.group('ref')}@{sha}{m.group('post')}{commento}"
        out.append(Correzione(rel, n, riga, nuova, "unpinned-action",
                              f"{m.group('tag')} oggi e' il commit {sha[:12]}: stesso codice, non cambia piu' da solo"))
    return out


def _requisiti(rel, righe, ris: Risolutori, note) -> list[Correzione]:
    out = []
    for n, riga in enumerate(righe, 1):
        testo = riga.split("#")[0].strip()
        m = _REQ.match(testo)
        if not testo or not m:
            continue
        versione = ris.versione_installata(m.group("name"))
        if not versione:
            note.append(f"{rel}:{n}: {m.group('name')}: non installato nell'ambiente del progetto, versione "
                        "sconosciuta: lasciato com'e'")
            continue
        marker = f" {m.group('marker')}" if m.group("marker") else ""
        commento = riga[len(riga.split("#")[0]):] if "#" in riga else ""
        nuova = f"{m.group('name')}{m.group('extras') or ''}=={versione}{marker}" + (f"  {commento}" if commento else "")
        out.append(Correzione(rel, n, riga, nuova, "unpinned-requirement",
                              f"la versione installata nell'ambiente del progetto e' {versione}"))
    return out


def _immagini(rel, righe, ris: Risolutori, note, pattern, regola) -> list[Correzione]:
    from tcv.tools.supplychain import _unpinned_image

    out, stadi = [], set()
    for n, riga in enumerate(righe, 1):
        m = pattern.match(riga)
        if not m:
            continue
        image = m.group("image")
        alias = re.search(r"\s+AS\s+(\S+)", m.group("rest") or "", re.I)
        if image.lower() in stadi:
            continue
        if alias:
            stadi.add(alias.group(1).lower())
        if not _unpinned_image(image):
            continue
        digest = ris.digest_immagine(image)
        if not digest:
            note.append(f"{rel}:{n}: {image}: digest non trovato (solo Docker Hub), lasciato com'e'")
            continue
        fissa = image if ":" in image.rsplit("/", 1)[-1] else f"{image}:latest"
        out.append(Correzione(rel, n, riga, f"{m.group('pre')}{fissa}@{digest}{m.group('rest')}", regola,
                              f"{fissa} oggi e' {digest[:19]}…: la stessa immagine a ogni build"))
    return out


# ----------------------------------------------------------------- uso
def diff(root: Path, correzioni: list[Correzione]) -> str:
    righe = []
    nuovi = testi_nuovi(root, correzioni)
    for file in sorted(nuovi):
        righe += difflib.unified_diff(_righe(root / file), nuovi[file].splitlines(), f"a/{file}", f"b/{file}",
                                      lineterm="")
    for c in correzioni:
        if c.comando:
            dove = f" (in {c.cartella})" if c.cartella else ""
            righe.append(f"$ {' '.join(c.comando)}{dove}   # {c.motivo}")
    return "\n".join(righe)


def testi_nuovi(root: Path, correzioni: list[Correzione]) -> dict[str, str]:
    """File -> nuovo contenuto. Una correzione la cui riga e' cambiata nel frattempo si salta."""
    out: dict[str, str] = {}
    for file in sorted({c.file for c in correzioni if not c.comando}):
        path = root / file
        raw = path.read_bytes()
        crlf = b"\r\n" in raw
        testo = raw.decode("utf-8")
        intero = next((c for c in correzioni if c.file == file and c.riga == 0 and not c.comando), None)
        if intero is not None:  # il file intero (un JSON riscritto)
            if testo.replace("\r\n", "\n") == intero.prima.replace("\r\n", "\n"):
                nuovo = intero.dopo.replace("\r\n", "\n")
                out[file] = nuovo.replace("\n", "\r\n") if crlf else nuovo
            continue
        righe = testo.splitlines()
        for c in correzioni:
            if c.file == file and 0 < c.riga <= len(righe) and righe[c.riga - 1] == c.prima:
                righe[c.riga - 1] = c.dopo.replace("\n", "\r\n") if crlf else c.dopo
        nuovo = ("\r\n" if crlf else "\n").join(righe) + ("\r\n" if crlf else "\n") if testo.endswith(("\n", "\r")) \
            else ("\r\n" if crlf else "\n").join(righe)
        if nuovo != testo:
            out[file] = nuovo
    return out


def esegui_comandi(root: Path, correzioni: list[Correzione]) -> list[str]:
    """Lancia i comandi delle correzioni (dopo applica). Restituisce una riga di esito per comando."""
    esiti = []
    for c in correzioni:
        if not c.comando:
            continue
        exe = which(c.comando[0])
        mostra = " ".join(c.comando)
        if not exe:
            esiti.append(f"da lanciare a mano (manca {c.comando[0]}): {mostra}")
            continue
        res = run([exe, *c.comando[1:]], cwd=root / c.cartella if c.cartella else root, timeout=900)
        esiti.append(f"{mostra}: " + ("fatto" if res.returncode == 0 else
                                       f"errore {res.returncode}: {(res.stderr or res.stdout).strip()[-300:]}"))
    return esiti


def applica(root: Path, correzioni: list[Correzione]) -> list[str]:
    scritti = []
    for file, testo in testi_nuovi(root, correzioni).items():
        path = root / file
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(testo)
        os.replace(tmp, path)
        scritti.append(file)
    return scritti
