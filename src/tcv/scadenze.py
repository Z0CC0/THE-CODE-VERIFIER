"""Soppressioni con scadenza: «ignora fino al 31/03/2027» o «fino alla versione 2.0», poi l'avviso torna.

In `.tcv.toml`: `[[suppress]] ... scade = "2027-03-31"` oppure `fino_alla_versione = "2.0"`.
Nel codice: `# tcv: ignore[B608] motivo (fino al 2027-03-31)` oppure `(fino alla 2.0)`; vale anche `scade`/`until`.
La versione del progetto si legge da pyproject.toml, package.json, Cargo.toml o dal tag git piu' recente.
"""

from __future__ import annotations

import json
import re
import subprocess  # nosec B404 - solo git con argomenti fissi
from datetime import date, timedelta
from functools import lru_cache
from pathlib import Path

from tcv.eta import oggi_locale
from tcv.lingua import M_, tr


_DATA = re.compile(r"\b(\d{4})-(\d{2})-(\d{2})\b|\b(\d{1,2})/(\d{1,2})/(\d{4})\b")
_IN_COMMENTO = re.compile(r"\(?\s*(?:fino\s+al(?:la)?(?:\s+versione)?|scade(?:\s+il)?|until|expires?)\s+"
                          r"(?P<val>v?\d[\w./-]*)\s*\)?", re.I)


def data(testo: str) -> date | None:
    m = _DATA.search(testo)
    if not m:
        return None
    try:
        if m.group(1):
            return date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
        return date(int(m.group(6)), int(m.group(5)), int(m.group(4)))
    except ValueError:
        return None


def _numeri(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v.lstrip("vV"))[:4])


@lru_cache(maxsize=64)
def versione_progetto(root: Path) -> str | None:
    try:
        import tomllib
        for nome, chiave in (("pyproject.toml", ("project", "version")), ("Cargo.toml", ("package", "version"))):
            p = root / nome
            if p.is_file():
                v = tomllib.loads(p.read_text(encoding="utf-8")).get(chiave[0], {}).get(chiave[1])
                if isinstance(v, str):
                    return v
        p = root / "package.json"
        if p.is_file():
            v = json.loads(p.read_text(encoding="utf-8")).get("version")
            if isinstance(v, str):
                return v
    except (OSError, ValueError):
        pass
    try:
        res = subprocess.run(["git", "describe", "--tags", "--abbrev=0"], cwd=root, capture_output=True,  # nosec B603 B607
                             text=True, timeout=20)
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def scaduta(valore: str, root: Path, oggi: date | None = None) -> str | None:
    """Il motivo per cui una scadenza (una data o una versione) e' passata, o None se vale ancora."""
    d = data(valore)
    if d is not None:
        return M_("scaduta il {data}", data=d.isoformat()) if (oggi or date.today()) > d else None
    if not _numeri(valore):
        return None
    attuale = versione_progetto(root.resolve())
    if attuale and _numeri(attuale) >= _numeri(valore):
        return M_("valeva fino alla versione {valore}, il progetto e' alla {attuale}", valore=valore, attuale=attuale)
    return None


def da_commento(motivo: str) -> str | None:
    m = _IN_COMMENTO.search(motivo)
    return m.group("val") if m else None


GIORNI_VICINI = 10


def entro(valore: str | None, oggi: date, giorni: int = GIORNI_VICINI) -> str | None:
    """La data (AAAA-MM-GG) se `valore` e' una data tra oggi e fra `giorni` giorni, altrimenti None (anche per una
    versione: non si sa quando arriva)."""
    d = data(valore or "")
    if d is not None and oggi <= d <= oggi + timedelta(days=giorni):
        return d.isoformat()
    return None


def soppressioni_vicine(cfg, oggi: date | None = None, giorni: int = GIORNI_VICINI) -> list[dict]:
    """Le [[suppress]] di .tcv.toml che scadono entro `giorni` giorni."""
    oggi = oggi or oggi_locale()
    out = []
    for s in cfg.suppressions:
        d = entro(s.scade, oggi, giorni)
        if d:
            out.append({"cosa": "soppressione", "scade": d, "regola": s.rule, "percorso": s.path, "motivo": s.reason})
    return out


def verdetti_vicini(verdetti: dict[str, dict], oggi: date | None = None, giorni: int = GIORNI_VICINI) -> list[dict]:
    """I verdetti con una scadenza (`scade`) entro `giorni` giorni."""
    oggi = oggi or oggi_locale()
    out = []
    for fp, v in verdetti.items():
        d = entro(v.get("scade"), oggi, giorni)
        if d:
            out.append({"cosa": "verdetto", "scade": d, "id": fp, "verdetto": v.get("verdict"),
                        "motivo": v.get("reason")})
    return out


def ordina(voci: list[dict], oggi: date | None = None) -> list[dict]:
    """Dalla piu' vicina, con i giorni che mancano."""
    oggi = oggi or oggi_locale()
    out = []
    for v in sorted(voci, key=lambda x: str(x.get("scade"))):
        d = data(str(v.get("scade")))
        if d is not None:
            out.append({**v, "giorni": (d - oggi).days})
    return out


def frase(v: dict) -> str:
    """Una riga per una cosa in scadenza."""
    quando = tr("oggi") if v.get("giorni") == 0 else tr("tra {giorni} giorni", giorni=v.get("giorni"))
    if v.get("cosa") == "verdetto":
        cosa = tr("verdetto {verdetto} su {id}", verdetto=v.get("verdetto"), id=str(v.get("id"))[:8])
    elif v.get("cosa") == "commento":
        cosa = tr("commento tcv: ignore[{regola}] in {percorso}:{riga}", regola=v.get("regola"),
                  percorso=v.get("percorso"), riga=v.get("riga"))
    else:
        cosa = tr("soppressione {regola}", regola=v.get("regola")) + (f" in {v.get('percorso')}" if v.get("percorso") else "")
    return tr("{cosa} scade il {scade} ({quando}): {motivo}", cosa=cosa, scade=v.get("scade"), quando=quando,
              motivo=v.get("motivo") or "").rstrip(": ")
