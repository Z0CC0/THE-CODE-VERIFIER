"""OpenVEX: le vulnerabilita' delle dipendenze che non toccano il progetto, in un formato che altri strumenti leggono.

Si scrivono come `not_affected`:
- gli avvisi delle dipendenze giudicati falsi positivi in una revisione (con il motivo della revisione);
- quelli in cui la funzione vulnerabile non viene mai chiamata (lo dice osv-scanner seguendo le chiamate) o la
  dipendenza non viene mai importata dal codice (`vulnerable_code_not_in_execute_path`).

Le stime (Rust e Go senza compilare, solo sviluppo, contesto locale) restano fuori: un VEX afferma, non stima.
Il file si passa a trivy con `trivy fs --vex tcv-report/report.openvex.json .` (o ad altri lettori di OpenVEX): gli
stessi avvisi non vengono piu' mostrati.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import PurePosixPath
from urllib.parse import quote

from tcv import __version__
from tcv.lingua import note_di, tr
from tcv.models import Category, Finding

CONTESTO = "https://openvex.dev/ns/v0.2.0"
MAI_CHIAMATA = "la funzione vulnerabile non viene mai chiamata"
MAI_IMPORTATA = "mai importata nel codice"

# lockfile o manifesto -> tipo di purl
_TIPO = {"package-lock.json": "npm", "npm-shrinkwrap.json": "npm", "pnpm-lock.yaml": "npm", "yarn.lock": "npm",
         "bun.lock": "npm", "package.json": "npm", "poetry.lock": "pypi", "uv.lock": "pypi", "Pipfile.lock": "pypi",
         "pdm.lock": "pypi", "pyproject.toml": "pypi", "Cargo.lock": "cargo", "Cargo.toml": "cargo",
         "go.mod": "golang", "go.sum": "golang", "composer.lock": "composer", "Gemfile.lock": "gem"}


def purl(f: Finding) -> str | None:
    """pkg:npm/%40scope/nome@1.0.0, pkg:pypi/nome@1.0, ... dal file in cui sta la dipendenza."""
    if not (f.package and f.version and f.path):
        return None
    nome = PurePosixPath(f.path).name
    tipo = _TIPO.get(nome) or ("pypi" if nome.startswith("requirements") else None)
    if tipo is None:
        return None
    pacchetto = f.package.lower().replace("_", "-") if tipo == "pypi" else f.package
    if tipo == "npm" and pacchetto.startswith("@") and "/" in pacchetto:
        scope, resto = pacchetto.split("/", 1)
        pacchetto = f"{quote(scope)}/{quote(resto)}"
    elif tipo != "golang":
        pacchetto = quote(pacchetto)
    return f"pkg:{tipo}/{pacchetto}@{quote(f.version)}"


def _perche(f: Finding) -> tuple[str | None, str] | None:
    """(giustificazione OpenVEX, spiegazione) se l'avviso non tocca il progetto, altrimenti None."""
    if f.review and f.review.get("verdict") == "false_positive":
        return None, tr("Falso positivo secondo la revisione: {motivo}", motivo=f.review.get('reason') or '').strip()
    for n in note_di(f, "it"):  # i segni sono in italiano; le note sono nella lingua della scansione
        if MAI_CHIAMATA in n:
            return "vulnerable_code_not_in_execute_path", tr("osv-scanner ha seguito le chiamate: la funzione "
                                                             "vulnerabile non viene mai chiamata dal codice")
        if MAI_IMPORTATA in n:
            return "vulnerable_code_not_in_execute_path", tr("la dipendenza e' dichiarata ma il codice non la importa mai")
    return None


def documento(findings: list[Finding], quando: str | None = None) -> dict:
    """Il documento OpenVEX (un dizionario pronto per json.dumps)."""
    quando = quando or datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    dichiarazioni = []
    visti: set[tuple[str, str]] = set()
    for f in sorted(findings, key=lambda x: (x.package or "", x.rule_id)):
        if f.category is not Category.DEPENDENCY:
            continue
        motivo = _perche(f)
        prodotto = purl(f)
        if motivo is None or prodotto is None:
            continue
        cve = sorted(a for a in [f.rule_id, *f.aliases] if a.upper().startswith("CVE-"))
        nome = cve[0] if cve else f.rule_id
        if (nome, prodotto) in visti:
            continue
        visti.add((nome, prodotto))
        altri = sorted({a for a in [f.rule_id, *f.aliases] if a != nome})
        voce: dict = {"vulnerability": {"name": nome, **({"aliases": altri} if altri else {})},
                      "products": [{"@id": prodotto}], "status": "not_affected"}
        giustificazione, spiegazione = motivo
        if giustificazione:
            voce["justification"] = giustificazione
        voce["impact_statement"] = spiegazione
        dichiarazioni.append(voce)
    impronta = hashlib.sha256(json.dumps(dichiarazioni, sort_keys=True).encode()).hexdigest()
    return {"@context": CONTESTO, "@id": f"https://openvex.dev/docs/public/vex-{impronta}",
            "author": "THE CODE VERIFIER", "role": tr("analisi del progetto"), "timestamp": quando, "version": 1,
            "tooling": f"THE CODE VERIFIER {__version__}", "statements": dichiarazioni}


def write_vex(result, path):
    """Scrive tcv-report/report.openvex.json (anche vuoto: nessuna dichiarazione)."""
    from tcv.report import _atomic_write
    _atomic_write(path, json.dumps(documento(result.findings), ensure_ascii=False, indent=2) + "\n")
    return path
