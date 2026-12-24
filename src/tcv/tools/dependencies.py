"""Built-in dependency checks: licenses, typosquatting, and (optionally,
with network access) abandoned or yanked packages."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.deps import Dependency, classify_license, collect, fill_licenses, typosquat_of
from tcv.models import Category, Finding, Severity
from tcv.tools.base import Tool
from tcv.tools.tests_runner import project_python

ABANDONED_DAYS = 2 * 365


def _license_findings(deps: list[Dependency]) -> list[Finding]:
    out = []
    for d in deps:
        cls = classify_license(d.licenses)
        if not cls:
            continue
        family, kind = cls
        if kind == "strong":
            sev, why = Severity.MEDIUM, ("obbliga a distribuire con la stessa licenza il codice che la usa "
                                         "se il programma viene distribuito o venduto")
        elif kind == "noncommercial":
            sev, why = Severity.HIGH, "vieta l'uso commerciale"
        else:
            sev, why = Severity.LOW, "obblighi limitati alle modifiche della libreria stessa"
        out.append(Finding(
            tool="dependencies", rule_id=f"license-{family.lower().replace(' ', '-')}",
            message=f"{d.name} {d.version or ''}: licenza {family} ({', '.join(d.licenses)}): {why}",
            severity=sev, category=Category.SUPPLY_CHAIN, path=d.source, package=d.name,
        ))
    return out


def _typosquat_findings(deps: list[Dependency]) -> list[Finding]:
    out = []
    for d in deps:
        pop = typosquat_of(d)
        if pop:
            out.append(Finding(
                tool="dependencies", rule_id="possible-typosquat",
                message=f"'{d.name}' differisce di una lettera dal pacchetto molto diffuso '{pop}': "
                        "verificare che non sia un errore di battitura o un pacchetto malevolo",
                severity=Severity.HIGH, category=Category.SUPPLY_CHAIN, path=d.source,
                package=d.name, cwe=["CWE-1357"],
            ))
    return out


def _fetch_json(url: str, timeout: int = 15) -> dict | None:
    req = urllib.request.Request(url, headers={"User-Agent": "the-code-verifier"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # tcv: ignore[B310] URL fisso del registro pubblico (https)
            return json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return None


def _parse_time(value: str) -> datetime | None:
    try:
        t = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)  # "2010-05-05" senza fuso: confrontabile con now


GIORNI_RECENTE = 7


def _da_depsdev(deps: list[Dependency], now: datetime, con_registri: bool) -> tuple[list[Finding], str]:
    """Da deps.dev: versioni pubblicate da pochi giorni, versioni deprecate, quante hanno una provenienza firmata."""
    from tcv import depsdev
    voci = depsdev.informazioni([(d.ecosystem, d.name, d.version or "") for d in deps if d.version])
    out: list[Finding] = []
    firmati = 0
    for d in deps:
        info = voci.get(depsdev.chiave(d.ecosystem, d.name, d.version or ""))
        if not info:
            continue
        firmati += bool(info.get("provenance"))
        quando = _parse_time(str(info.get("published") or ""))
        if quando and (now - quando).days < GIORNI_RECENTE:
            out.append(Finding(
                tool="dependencies", rule_id="versione-recente", severity=Severity.LOW,
                category=Category.SUPPLY_CHAIN, path=d.source, package=d.name, version=d.version,
                message=f"{d.name} {d.version} e' stata pubblicata {(now - quando).days} giorni fa: i pacchetti "
                        "malevoli di solito vengono scoperti e ritirati nei primi giorni, aspettare riduce il rischio"))
        if info.get("deprecated") and not con_registri:
            out.append(Finding(
                tool="dependencies", rule_id="deprecated-package", severity=Severity.MEDIUM,
                category=Category.SUPPLY_CHAIN, path=d.source, package=d.name, version=d.version,
                message=f"{d.name} {d.version} e' dichiarata deprecata dagli autori"))
    nota = f"provenienza firmata (SLSA o attestazioni) per {firmati} su {len(voci)}" if voci else ""
    return out, nota


def _script_di_installazione(ctx) -> list[Finding]:
    """Pacchetti che eseguono uno script quando si installano (package-lock.json hasInstallScript): e' il modo in cui
    un pacchetto compromesso agisce. Informativo: ci sono anche pacchetti onesti che lo fanno (esbuild, electron)."""
    out = []
    for rel in ctx.files:
        if PurePosixPath(rel).name != "package-lock.json":
            continue
        try:
            dati = json.loads((ctx.root / rel).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        for percorso, info in (dati.get("packages") or {}).items():
            if percorso and isinstance(info, dict) and info.get("hasInstallScript"):
                nome = percorso.rsplit("node_modules/", 1)[-1]
                out.append(Finding(
                    tool="dependencies", rule_id="script-di-installazione", severity=Severity.INFO,
                    category=Category.SUPPLY_CHAIN, path=rel, package=nome, version=info.get("version"),
                    message=f"{nome} {info.get('version') or ''} esegue uno script quando si installa: con "
                            "npm install --ignore-scripts non parte"))
    return out


def _ultima(tempi: list[datetime | None]) -> datetime | None:
    validi = [t for t in tempi if t is not None]
    return max(validi) if validi else None


def _da_pypi(d: Dependency, data: dict, out: list[Finding]) -> datetime | None:
    """Versione ritirata (yanked) da PyPI; restituisce la data dell'ultima versione pubblicata."""
    releases = data.get("releases") or {}
    files = releases.get(d.version or "", []) if d.version else []
    if d.version and files and all(f.get("yanked") for f in files):
        reason = next((f.get("yanked_reason") for f in files if f.get("yanked_reason")), "")
        out.append(Finding(
            tool="dependencies", rule_id="yanked-version",
            message=f"{d.name} {d.version} e' stata ritirata dagli autori"
                    + (f": {reason}" if reason else ""),
            severity=Severity.MEDIUM, category=Category.SUPPLY_CHAIN, path=d.source, package=d.name))
    return _ultima([_parse_time(f.get("upload_time_iso_8601", "")) for v in releases.values() for f in v])


def _pubblicatore_precedente(data: dict, versione: str | None) -> str | None:
    """Chi ha pubblicato la versione uscita subito prima di quella installata."""
    versioni = data.get("versions") or {}
    tempi = data.get("time") or {}
    precedenti = [v for v in versioni if v != versione and tempi.get(v, "") < tempi.get(versione or "", "")]
    prima = max(precedenti, key=lambda v: tempi.get(v, ""), default=None)
    return _pubblicatore(versioni, prima)


def _pubblicatore(versioni: dict, versione: str | None) -> str | None:
    return ((versioni.get(versione or "") or {}).get("_npmUser") or {}).get("name")


def _da_npm(d: Dependency, data: dict, out: list[Finding]) -> datetime | None:
    """Pubblicatore cambiato e pacchetto deprecato da npm; restituisce la data dell'ultima versione pubblicata."""
    versioni = data.get("versions") or {}
    chi = _pubblicatore(versioni, d.version)
    chi_prima = _pubblicatore_precedente(data, d.version)
    if chi and chi_prima and chi != chi_prima:
        out.append(Finding(
            tool="dependencies", rule_id="pubblicatore-cambiato", severity=Severity.LOW,
            category=Category.SUPPLY_CHAIN, path=d.source, package=d.name, version=d.version,
            message=f"{d.name} {d.version} e' stata pubblicata da un account diverso dalla versione prima "
                    f"({chi_prima} -> {chi}): puo' essere normale, o un account rubato"))
    if data.get("deprecated") or (versioni.get(d.version or "", {}) or {}).get("deprecated"):
        out.append(Finding(
            tool="dependencies", rule_id="deprecated-package",
            message=f"{d.name} e' dichiarato deprecato dagli autori",
            severity=Severity.MEDIUM, category=Category.SUPPLY_CHAIN, path=d.source, package=d.name))
    # "modified" changes with any metadata edit: use the latest version publish date.
    return _ultima([_parse_time(v) for k, v in (data.get("time") or {}).items() if k not in ("created", "modified")])


# ecosistema -> (indirizzo del registro, lettura della risposta)
_REGISTRI = {
    "pypi": (lambda nome: f"https://pypi.org/pypi/{nome}/json", _da_pypi),
    "npm": (lambda nome: f"https://registry.npmjs.org/{nome}", _da_npm),
}


def online_findings(deps: list[Dependency], now: datetime, fetch=_fetch_json) -> tuple[list[Finding], int]:
    out: list[Finding] = []
    checked = 0
    for d in deps:
        registro = _REGISTRI.get(d.ecosystem)
        if registro is None:
            continue
        indirizzo, leggi = registro
        data = fetch(indirizzo(d.name))
        if not data:
            continue
        checked += 1
        last = leggi(d, data, out)
        if last and (now - last).days > ABANDONED_DAYS:
            out.append(Finding(
                tool="dependencies", rule_id="possibly-abandoned",
                message=f"{d.name}: nessuna nuova versione da {(now - last).days // 365} anni "
                        f"(ultima {last.date()}): le vulnerabilita' future potrebbero non essere corrette",
                severity=Severity.LOW, category=Category.SUPPLY_CHAIN, path=d.source, package=d.name))
    return out, checked


class Dependencies(Tool):
    name = "dependencies"
    description = "Interno: licenze, nomi sospetti (typosquatting), pacchetti abbandonati o ritirati"
    builtin = True

    def applicable(self, ctx):
        return bool(ctx.lockfiles or ctx.requirement_files or any(
            f.endswith(("package.json", "go.mod")) for f in ctx.files)), "nessun file di dipendenze"

    def relevant(self, ctx):
        from tcv.tools.extra import dependency_files
        return ctx.touches(dependency_files(ctx))

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        deps = collect(ctx)
        notes = fill_licenses(deps, ctx, project_python(ctx.root, cfg.untrusted))
        recenti: list[Finding] = []
        if cfg.licenze_online:
            from tcv.deps import fill_licenses_online
            online = fill_licenses_online(deps)
            if online:
                notes.append(f"licenze di {online} pacchetti da deps.dev")
            recenti, nota = _da_depsdev(deps, datetime.now(timezone.utc), cfg.deps_online)
            if nota:
                notes.append(nota)
        findings = _license_findings(deps) + _typosquat_findings(deps) + recenti + _script_di_installazione(ctx)
        known = sum(1 for d in deps if d.licenses)
        detail = [f"{len(deps)} dipendenze, licenza nota per {known}"]
        if cfg.deps_online:
            extra, checked = online_findings(deps, datetime.now(timezone.utc))
            findings += extra
            detail.append(f"controllo online su {checked} pacchetti")
        else:
            detail.append("controllo online disattivato ([dependencies] online = true)")
        return findings, "; ".join(detail + notes)
