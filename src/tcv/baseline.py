"""Compare a scan with a previous report.json."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from tcv.lingua import tr
from tcv.models import SEMPLIFICA, Finding, Status


@dataclass
class BaselineDiff:
    source: str
    new: int = 0
    existing: int = 0
    resolved: list[dict] = field(default_factory=list)
    returned: int = 0  # tornati: c'erano, erano spariti, ricompaiono (non contati in new)

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "new": self.new,
            "returned": self.returned,
            "existing": self.existing,
            "resolved": len(self.resolved),
            "resolved_findings": self.resolved,
        }


def load_report(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(tr("baseline non leggibile ({percorso}): {errore}", percorso=path, errore=exc)) from exc
    if not isinstance(data, dict) or "findings" not in data:
        raise ValueError(tr("{percorso} non e' un report di THE CODE VERIFIER", percorso=path))
    return data


def rotto(path: Path) -> bool:
    """report.json c'e' ma non si legge: JSON rovinato o non e' un report di TCV (un file bloccato da un altro
    programma non e' rotto: si riprova la volta dopo)."""
    try:
        testo = Path(path).read_text(encoding="utf-8-sig")
    except OSError:
        return False
    try:
        data = json.loads(testo)
    except ValueError:
        return True
    return not isinstance(data, dict) or not isinstance(data.get("findings"), list)


def nome_da_parte(path: Path) -> str:
    """Il nome che prende un report rotto messo da parte: report.rotto-AAAAMMGG-HHMMSS.json, con l'ora del file
    (lo stesso nome prima e dopo il controllo)."""
    from datetime import datetime
    try:
        quando = datetime.fromtimestamp(Path(path).stat().st_mtime)
    except OSError:
        quando = datetime.now()
    return f"report.rotto-{quando:%Y%m%d-%H%M%S}.json"


def metti_da_parte(path: Path) -> Path | None:
    """Se report.json e' rotto lo rinomina accanto (nome_da_parte: non si cancella niente) e dice dove; None se il
    report si legge, non c'e' o non si puo' spostare."""
    path = Path(path)
    if not path.is_file() or not rotto(path):
        return None
    nome = nome_da_parte(path)
    nuovo, n = path.with_name(nome), 2
    while nuovo.exists():  # un altro report rotto con la stessa ora: non si sovrascrive
        nuovo, n = path.with_name(nome.replace(".json", f"-{n}.json")), n + 1
    try:
        path.rename(nuovo)
    except OSError:
        return None
    return nuovo


def compare(findings: list[Finding], baseline: dict, source: str) -> BaselineDiff:
    """Segna ogni risultato attivo come nuovo o gia' presente e conta nuovi, presenti e risolti. Il codice che si puo'
    accorciare si segna ma non si conta: non e' un problema."""
    old_active = {
        f["fingerprint"]: f for f in baseline.get("findings", [])
        if f.get("fingerprint") and f.get("status") == "active"
    }
    diff = BaselineDiff(source=source)
    current = set()
    for f in findings:
        if f.status is not Status.ACTIVE:
            continue
        current.add(f.fingerprint)
        if f.fingerprint in old_active:
            f.baseline = "existing"
            diff.existing += not f.da_semplificare
        else:
            f.baseline = "new"
            diff.new += not f.da_semplificare
    for fp, f in old_active.items():
        if fp not in current and f.get("tool") != SEMPLIFICA:
            diff.resolved.append({
                k: f.get(k) for k in ("tool", "rule_id", "severity", "path", "line", "message")
            })
    return diff
