"""Built-in dependency checks: licenses, typosquatting, and (optionally,
with network access) abandoned or yanked packages."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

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
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None


def online_findings(deps: list[Dependency], now: datetime, fetch=_fetch_json) -> tuple[list[Finding], int]:
    out, checked = [], 0
    for d in deps:
        if d.ecosystem == "pypi":
            data = fetch(f"https://pypi.org/pypi/{d.name}/json")
            if not data:
                continue
            checked += 1
            releases = data.get("releases") or {}
            files = releases.get(d.version or "", []) if d.version else []
            if d.version and files and all(f.get("yanked") for f in files):
                reason = next((f.get("yanked_reason") for f in files if f.get("yanked_reason")), "")
                out.append(Finding(
                    tool="dependencies", rule_id="yanked-version",
                    message=f"{d.name} {d.version} e' stata ritirata dagli autori"
                            + (f": {reason}" if reason else ""),
                    severity=Severity.MEDIUM, category=Category.SUPPLY_CHAIN, path=d.source, package=d.name))
            tempi = [_parse_time(f.get("upload_time_iso_8601", "")) for v in releases.values() for f in v]
            validi = [t for t in tempi if t is not None]
            last = max(validi) if validi else None
        elif d.ecosystem == "npm":
            data = fetch(f"https://registry.npmjs.org/{d.name}")
            if not data:
                continue
            checked += 1
            if data.get("deprecated") or ((data.get("versions") or {}).get(d.version or "", {}) or {}).get("deprecated"):
                out.append(Finding(
                    tool="dependencies", rule_id="deprecated-package",
                    message=f"{d.name} e' dichiarato deprecato dagli autori",
                    severity=Severity.MEDIUM, category=Category.SUPPLY_CHAIN, path=d.source, package=d.name))
            # "modified" changes with any metadata edit: use the latest version publish date.
            date = [_parse_time(v) for k, v in (data.get("time") or {}).items()
                    if k not in ("created", "modified")]
            buone = [t for t in date if t is not None]
            last = max(buone) if buone else None
        else:
            continue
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
        if cfg.licenze_online:
            from tcv.deps import fill_licenses_online
            online = fill_licenses_online(deps)
            if online:
                notes.append(f"licenze di {online} pacchetti da deps.dev")
        findings = _license_findings(deps) + _typosquat_findings(deps)
        known = sum(1 for d in deps if d.licenses)
        detail = [f"{len(deps)} dipendenze, licenza nota per {known}"]
        if cfg.deps_online:
            extra, checked = online_findings(deps, datetime.now(timezone.utc))
            findings += extra
            detail.append(f"controllo online su {checked} pacchetti")
        else:
            detail.append("controllo online disattivato ([dependencies] online = true)")
        return findings, "; ".join(detail + notes)
