"""Da dove arriva una dipendenza: la catena dalla dipendenza diretta del progetto al pacchetto.

Serve per le vulnerabilita' che non si correggono da sole (un salto di versione principale in
una dipendenza indiretta): per sistemarle si aggiorna la dipendenza diretta che la porta dentro.
Legge i lockfile senza dipendenze esterne: pnpm-lock.yaml (v6-v9), package-lock.json (v2-v3),
Cargo.lock. Un lockfile che non si capisce da' None, mai un errore.
"""

from __future__ import annotations

import json
import re
from collections import deque
from functools import lru_cache
from pathlib import Path

from tcv.lingua import tr

MAX_CATENA = 8


def _chiave(nome: str, versione: str) -> str:
    return f"{nome}@{versione}"


# ------------------------------------------------------------------- pnpm
_PNPM_VOCE = re.compile(r"^  '?(?P<nome>(?:@[^/@\s]+/)?[^@\s'/]+)@(?P<ver>[^(':\s]+)[^:]*'?:\s*(?:\{\})?\s*$")
_PNPM_DIP = re.compile(r"^      '?(?P<nome>(?:@[^/@\s]+/)?[^:'\s]+)'?:\s*'?(?P<ver>[^(\s']+)")


def _pnpm(testo: str) -> tuple[dict[str, set[str]], set[str]]:
    """(grafo nome@versione -> dipendenze, dipendenze dirette) dall'ultimo documento YAML del lockfile."""
    documento = testo.split("\n---\n")[-1]
    righe = documento.splitlines()
    grafo: dict[str, set[str]] = {}
    dirette: set[str] = set()
    sezione = None
    corrente = None
    diretta_nome = None
    for r in righe:
        if r and not r.startswith(" "):
            sezione = r.rstrip(":").strip()
            corrente = None
            continue
        if sezione == "snapshots":
            m = _PNPM_VOCE.match(r)
            if m:
                corrente = _chiave(m.group("nome"), m.group("ver"))
                grafo.setdefault(corrente, set())
                continue
            if corrente and r.startswith("      ") and not r.startswith("       "):
                d = _PNPM_DIP.match(r)
                if d:
                    grafo[corrente].add(_chiave(d.group("nome"), d.group("ver")))
        elif sezione == "importers":
            m = re.match(r"^      '?(?P<nome>(?:@[^/@\s]+/)?[^:'\s]+)'?:\s*$", r)
            if m:
                diretta_nome = m.group("nome")
                continue
            v = re.match(r"^        version:\s*'?(?P<ver>[^(\s']+)", r)
            if v and diretta_nome and not v.group("ver").startswith("link:"):
                dirette.add(_chiave(diretta_nome, v.group("ver")))
    return grafo, dirette


# -------------------------------------------------------------------- npm
def _npm(testo: str) -> tuple[dict[str, set[str]], set[str]]:
    data = json.loads(testo)
    pacchetti = data.get("packages") or {}
    versioni: dict[str, str] = {}     # percorso in node_modules -> nome@versione
    for percorso, info in pacchetti.items():
        if percorso and isinstance(info, dict) and info.get("version"):
            nome = info.get("name") or percorso.rsplit("node_modules/", 1)[-1]
            versioni[percorso] = _chiave(nome, info["version"])

    def risolvi(da: str, nome: str) -> str | None:
        """Come Node: node_modules piu' vicino, risalendo."""
        base = da
        while True:
            cand = f"{base}/node_modules/{nome}" if base else f"node_modules/{nome}"
            if cand in versioni:
                return versioni[cand]
            if not base:
                return None
            base = base.rsplit("/node_modules/", 1)[0] if "/node_modules/" in base else ""

    grafo: dict[str, set[str]] = {}
    for percorso, info in pacchetti.items():
        if not percorso or percorso not in versioni:
            continue
        figli = {**(info.get("dependencies") or {}), **(info.get("optionalDependencies") or {})}
        grafo.setdefault(versioni[percorso], set()).update(
            x for n in figli if (x := risolvi(percorso, n)))
    radice = pacchetti.get("") or {}
    dirette = {x for n in {**(radice.get("dependencies") or {}), **(radice.get("devDependencies") or {}),
                           **(radice.get("optionalDependencies") or {})} if (x := risolvi("", n))}
    return grafo, dirette


# ------------------------------------------------------------------ Cargo
def _cargo(testo: str) -> tuple[dict[str, set[str]], set[str]]:
    pacchetti = []
    for blocco in testo.split("[[package]]")[1:]:
        nome = re.search(r'^name = "([^"]+)"', blocco, re.M)
        ver = re.search(r'^version = "([^"]+)"', blocco, re.M)
        if not (nome and ver):
            continue
        dip = re.search(r"^dependencies = \[(.*?)\]", blocco, re.M | re.S)
        voci = re.findall(r'"([^"]+)"', dip.group(1)) if dip else []
        locale = not re.search(r"^source = ", blocco, re.M)
        pacchetti.append((nome.group(1), ver.group(1), voci, locale))
    per_nome: dict[str, list[str]] = {}
    for n, v, _, _ in pacchetti:
        per_nome.setdefault(n, []).append(v)
    grafo: dict[str, set[str]] = {}
    dirette: set[str] = set()
    for n, v, voci, locale in pacchetti:
        figli = set()
        for voce in voci:
            parti = voce.split(" ")
            versione = parti[1] if len(parti) > 1 else (per_nome.get(parti[0]) or [""])[0]
            figli.add(_chiave(parti[0], versione))
        grafo[_chiave(n, v)] = figli
        if locale:
            dirette |= figli
    return grafo, dirette


@lru_cache(maxsize=32)
def _leggi(percorso: str, mtime: float) -> tuple[dict[str, set[str]], set[str]] | None:
    p = Path(percorso)
    try:
        testo = p.read_text(encoding="utf-8")
        if p.name == "pnpm-lock.yaml":
            return _pnpm(testo)
        if p.name in ("package-lock.json", "npm-shrinkwrap.json"):
            return _npm(testo)
        if p.name == "Cargo.lock":
            return _cargo(testo)
    except (OSError, ValueError, UnicodeDecodeError, AttributeError, TypeError):
        return None
    return None


def _radici_pnpm(testo: str) -> tuple[set[str], set[str]]:
    documento = testo.split("\n---\n")[-1]
    prod: set[str] = set()
    dev: set[str] = set()
    sezione = gruppo = nome = None
    for r in documento.splitlines():
        if r and not r.startswith(" "):
            sezione = r.rstrip(":").strip()
            continue
        if sezione != "importers":
            continue
        g = re.match(r"^    (dependencies|devDependencies|optionalDependencies):\s*$", r)
        if g:
            gruppo, nome = g.group(1), None
            continue
        m = re.match(r"^      '?(?P<nome>(?:@[^/@\s]+/)?[^:'\s]+)'?:\s*$", r)
        if m:
            nome = m.group("nome")
            continue
        v = re.match(r"^        version:\s*'?(?P<ver>[^(\s']+)", r)
        if v and nome and gruppo and not v.group("ver").startswith("link:"):
            (dev if gruppo == "devDependencies" else prod).add(_chiave(nome, v.group("ver")))
    return prod, dev


def _radici_npm(testo: str) -> tuple[set[str], set[str]]:
    data = json.loads(testo)
    pacchetti = data.get("packages") or {}
    radice = pacchetti.get("") or {}

    def versione(nome: str) -> str | None:
        info = pacchetti.get(f"node_modules/{nome}") or {}
        return _chiave(nome, info["version"]) if info.get("version") else None
    prod = {x for n in {**(radice.get("dependencies") or {}), **(radice.get("optionalDependencies") or {})}
            if (x := versione(n))}
    dev = {x for n in (radice.get("devDependencies") or {}) if (x := versione(n))}
    return prod, dev


@lru_cache(maxsize=32)
def _raggiungibili(percorso: str, mtime: float) -> tuple[frozenset[str], frozenset[str]] | None:
    """(raggiungibili dalle dipendenze di produzione, dalle dipendenze di sviluppo)."""
    p = Path(percorso)
    letto = _leggi(percorso, mtime)
    if not letto:
        return None
    try:
        testo = p.read_text(encoding="utf-8")
        prod, dev = _radici_pnpm(testo) if p.name == "pnpm-lock.yaml" else _radici_npm(testo)
    except (OSError, ValueError):
        return None
    grafo = letto[0]

    def chiusura(radici: set[str]) -> frozenset[str]:
        visti, coda = set(radici), deque(radici)
        while coda:
            for figlio in grafo.get(coda.popleft(), ()):
                if figlio not in visti:
                    visti.add(figlio)
                    coda.append(figlio)
        return frozenset(visti)
    return chiusura(prod), chiusura(dev)


def solo_sviluppo(lockfile: Path, nome: str, versione: str) -> bool:
    """La versione serve solo allo sviluppo (devDependencies e le loro dipendenze): non finisce nel programma.
    Solo per npm e pnpm; electron e' l'eccezione (sta nelle devDependencies ma e' il programma)."""
    if lockfile.name not in ("pnpm-lock.yaml", "package-lock.json") or nome in ("electron", "electron-nightly"):
        return False
    try:
        r = _raggiungibili(str(lockfile), lockfile.stat().st_mtime)
    except OSError:
        return False
    if not r:
        return False
    k = _chiave(nome, versione)
    return k in r[1] and k not in r[0]


def catena(lockfile: Path, nome: str, versione: str) -> list[str] | None:
    """[diretta, ..., nome@versione], la piu' corta; [nome@versione] se e' gia' diretta; None se non si sa."""
    try:
        letto = _leggi(str(lockfile), lockfile.stat().st_mtime)
    except OSError:
        return None
    if not letto:
        return None
    grafo, dirette = letto
    obiettivo = _chiave(nome, versione)
    if obiettivo in dirette:
        return [obiettivo]
    coda = deque([d] for d in sorted(dirette))
    visti = set(dirette)
    while coda:
        via = coda.popleft()
        if len(via) > MAX_CATENA:
            continue
        for figlio in sorted(grafo.get(via[-1], ())):
            if figlio == obiettivo:
                return [*via, figlio]
            if figlio not in visti:
                visti.add(figlio)
                coda.append([*via, figlio])
    return None


def dirette(lockfile: Path) -> set[str] | None:
    """Le dipendenze dirette (nome@versione) scritte nel lockfile (pnpm, npm, Cargo), o None se non si sa."""
    try:
        letto = _leggi(str(lockfile), lockfile.stat().st_mtime)
    except OSError:
        return None
    return set(letto[1]) if letto else None


def spiega_catena(c: list[str]) -> str:
    if len(c) == 1:
        return tr("{pacchetto} e' una dipendenza diretta del progetto", pacchetto=c[0])
    return tr("arriva da {diretta} ({catena}): si sistema aggiornando {nome}", diretta=c[0], catena=" > ".join(c),
              nome=c[0].rsplit("@", 1)[0])
