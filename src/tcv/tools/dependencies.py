"""Built-in dependency checks: licenses, typosquatting, and (optionally,
with network access) abandoned or yanked packages."""

from __future__ import annotations

import json
import re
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
from tcv.lingua import M_, N_, tr, unisci

ABANDONED_DAYS = 2 * 365


def _license_findings(deps: list[Dependency]) -> list[Finding]:
    out = []
    for d in deps:
        cls = classify_license(d.licenses)
        if not cls:
            continue
        family, kind = cls
        if kind == "strong":
            sev, why = Severity.MEDIUM, M_("obbliga a distribuire con la stessa licenza il codice che la usa "
                                           "se il programma viene distribuito o venduto")
        elif kind == "noncommercial":
            sev, why = Severity.HIGH, M_("vieta l'uso commerciale")
        else:
            sev, why = Severity.LOW, M_("obblighi limitati alle modifiche della libreria stessa")
        # "non commerciale" (tcv.deps) e' una parola, le altre famiglie sono sigle (GPL, MPL...)
        famiglia = M_("non commerciale") if family == "non commerciale" else family
        out.append(Finding(
            tool="dependencies", rule_id=f"license-{family.lower().replace(' ', '-')}",
            message=M_("{nome} {versione}: licenza {famiglia} ({licenze}): {perche}", nome=d.name,
                       versione=d.version or '', famiglia=famiglia, licenze=", ".join(d.licenses), perche=why),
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
                message=M_("'{nome}' differisce di una lettera dal pacchetto molto diffuso '{famoso}': "
                           "verificare che non sia un errore di battitura o un pacchetto malevolo",
                           nome=d.name, famoso=pop),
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
SCORECARD_BASSO = 3      # sotto: progetto sorgente con poche buone pratiche (OpenSSF Scorecard, da 0 a 10)
VOLTE_PIU_USATO = 100    # un nome simile scaricato almeno 100 volte di piu': possibile pacchetto finto


def dirette(ctx, deps: list[Dependency]) -> set[tuple[str, str]]:
    """(ecosistema, nome) delle dipendenze scritte dal progetto: dai lockfile npm, pnpm e Cargo (che sanno quali
    sono dirette), da requirements e pyproject, da go.mod."""
    from tcv.catene import dirette as dirette_del_lock
    out: set[tuple[str, str]] = set()
    letti: dict[str, set[str] | None] = {}
    for d in deps:
        nome_file = PurePosixPath(d.source).name
        if nome_file in ("package-lock.json", "pnpm-lock.yaml", "Cargo.lock", "npm-shrinkwrap.json"):
            if d.source not in letti:
                letti[d.source] = dirette_del_lock(ctx.root / d.source)
            if f"{d.name}@{d.version}" in (letti[d.source] or set()):
                out.add((d.ecosystem, d.name))
        elif d.direct and (nome_file.startswith("requirements") or nome_file in ("pyproject.toml", "go.mod")):
            out.add((d.ecosystem, d.name))
    return out


def _stato_pypi(d: Dependency, info: dict) -> Finding | None:
    """Lo stato del progetto su PyPI (project status markers): in quarantena e' il segno dei pacchetti sospetti di
    malware, archiviato o deprecato vuol dire che gli autori non lo seguono piu'."""
    stato, perche = info.get("status"), info.get("status_reason")
    coda = M_(" (motivo dichiarato: {motivo})", motivo=perche) if perche else ""
    if stato == "quarantined":
        return Finding(
            tool="dependencies", rule_id="pacchetto-in-quarantena", severity=Severity.CRITICAL,
            category=Category.SUPPLY_CHAIN, path=d.source, package=d.name, version=d.version, cwe=["CWE-506"],
            message=M_("{nome} {versione}: PyPI ha messo il progetto in quarantena, lo stato dei pacchetti sospetti "
                       "di contenere malware{coda}: non installarlo e controllare i computer dove e' stato installato",
                       nome=d.name, versione=d.version, coda=coda))
    if stato in ("archived", "deprecated"):
        messaggio = (M_("{nome}: su PyPI il progetto e' archiviato{coda}: non riceve piu' correzioni, da sostituire",
                        nome=d.name, coda=coda) if stato == "archived" else
                     M_("{nome}: su PyPI il progetto e' dichiarato deprecato{coda}: non riceve piu' correzioni, da "
                        "sostituire", nome=d.name, coda=coda))
        return Finding(
            tool="dependencies", rule_id="progetto-archiviato" if stato == "archived" else "deprecated-package",
            severity=Severity.MEDIUM, category=Category.SUPPLY_CHAIN, path=d.source, package=d.name,
            version=d.version, message=messaggio)
    return None


def _poco_mantenuto(d: Dependency, info: dict, progetti: dict, gia: set[str]) -> Finding | None:
    """Punteggio OpenSSF Scorecard basso o nessuna attivita' recente nel repository sorgente."""
    sc = progetti.get(info.get("project") or "") or {}
    punteggio, mantenuto = sc.get("punteggio"), sc.get("mantenuto")
    basso = isinstance(punteggio, (int, float)) and punteggio < SCORECARD_BASSO
    if not (basso or mantenuto == 0) or d.name in gia:
        return None
    dati = unisci(", ", [x for x in (M_("punteggio {punteggio}/10", punteggio=punteggio) if punteggio is not None
                                     else "",
                                     M_("nessuna attivita' negli ultimi 90 giorni") if mantenuto == 0 else "") if x])
    return Finding(
        tool="dependencies", rule_id="poco-mantenuto", severity=Severity.LOW,
        category=Category.SUPPLY_CHAIN, path=d.source, package=d.name, version=d.version,
        message=M_("{nome}: il repository {progetto} ha pochi segni di manutenzione (OpenSSF Scorecard: {dati}): "
                   "non e' un difetto, ma le correzioni future potrebbero non arrivare", nome=d.name,
                   progetto=info['project'], dati=dati))


def _nome_simile(d: Dependency) -> Finding | None:
    """Un pacchetto dal nome simile scaricato almeno VOLTE_PIU_USATO volte di piu'."""
    from tcv import depsdev
    s = depsdev.simili(d.ecosystem, d.name)
    mio = s.get("scaricamenti") or 0
    famosi = [(n, x) for n, x in s.get("simili") or [] if x and x >= VOLTE_PIU_USATO * max(mio, 1)]
    if not famosi:
        return None
    n, x = max(famosi, key=lambda v: v[1])
    return Finding(
        tool="dependencies", rule_id="nome-simile", severity=Severity.MEDIUM,
        category=Category.SUPPLY_CHAIN, path=d.source, package=d.name, version=d.version, cwe=["CWE-1357"],
        message=M_("'{nome}' ha un nome simile a '{simile}', scaricato {volte} volte di piu': controllare che sia "
                   "il pacchetto voluto e non un errore di battitura o un pacchetto finto", nome=d.name, simile=n,
                   volte=x // max(mio, 1)))


def _salute(deps: list[Dependency], voci: dict, diretti: set[tuple[str, str]], gia: set[str]) -> list[Finding]:
    """Con [dependencies] online: il punteggio OpenSSF Scorecard del repository sorgente e i nomi simili a pacchetti
    molto piu' usati, solo per le dipendenze dirette che deps.dev conosce (quindi pubbliche)."""
    from tcv import depsdev
    scelte = [(d, voci[k]) for d in deps if (d.ecosystem, d.name) in diretti
              and (k := depsdev.chiave(d.ecosystem, d.name, d.version or "")) in voci]
    progetti = depsdev.progetti([i["project"] for _, i in scelte if i.get("project")])
    out: list[Finding] = []
    visti: set[tuple[str, str]] = set()
    for d, info in scelte:
        if (d.ecosystem, d.name) in visti:
            continue
        visti.add((d.ecosystem, d.name))
        out += [f for f in (_poco_mantenuto(d, info, progetti, gia), _nome_simile(d)) if f is not None]
    return out


def _aggiungi_da_depsdev(d: Dependency, info: dict, now: datetime, con_registri: bool, out: list[Finding]) -> None:
    """Gli avvisi di una dipendenza che deps.dev conosce: stato su PyPI, versione recente, versione deprecata."""
    stato = _stato_pypi(d, info) if d.ecosystem == "pypi" else None
    if stato is not None and not any(f.package == d.name and f.rule_id == stato.rule_id for f in out):
        out.append(stato)
    quando = _parse_time(str(info.get("published") or ""))
    if quando and (now - quando).days < GIORNI_RECENTE:
        giorni = (now - quando).days
        if giorni <= 0:
            messaggio = M_("{nome} {versione} e' stata pubblicata meno di un giorno fa: i pacchetti malevoli di solito "
                           "vengono scoperti e ritirati nei primi giorni, aspettare riduce il rischio", nome=d.name,
                           versione=d.version)
        elif giorni == 1:
            messaggio = M_("{nome} {versione} e' stata pubblicata 1 giorno fa: i pacchetti malevoli di solito vengono "
                           "scoperti e ritirati nei primi giorni, aspettare riduce il rischio", nome=d.name,
                           versione=d.version)
        else:
            messaggio = M_("{nome} {versione} e' stata pubblicata {giorni} giorni fa: i pacchetti malevoli di solito "
                           "vengono scoperti e ritirati nei primi giorni, aspettare riduce il rischio", nome=d.name,
                           versione=d.version, giorni=giorni)
        out.append(Finding(
            tool="dependencies", rule_id="versione-recente", severity=Severity.LOW,
            category=Category.SUPPLY_CHAIN, path=d.source, package=d.name, version=d.version, message=messaggio))
    if info.get("deprecated") and not con_registri:
        out.append(Finding(
            tool="dependencies", rule_id="deprecated-package", severity=Severity.MEDIUM,
            category=Category.SUPPLY_CHAIN, path=d.source, package=d.name, version=d.version,
            message=M_("{nome} {versione} e' dichiarata deprecata dagli autori", nome=d.name, versione=d.version)))


# Le varianti per piattaforma: la stessa release pubblicata come un pacchetto per ogni sistema e processore
# (@esbuild/win32-x64, @typescript/typescript-linux-arm64, @rollup/rollup-darwin-arm64, lightningcss-win32-x64-msvc,
# windows_x86_64_msvc). Si riconoscono dalle ultime parti del nome, staccate da - _ o /: almeno una e' un sistema o
# un processore, le altre possono dire la libreria C o l'ABI (gnu, musl, msvc...).
_SISTEMI = ("win32", "windows", "win", "darwin", "macos", "osx", "linux", "freebsd", "openbsd", "netbsd", "dragonfly",
            "sunos", "solaris", "illumos", "aix", "android", "ios", "wasi", "wasm32", "emscripten")
_PROCESSORI = ("x86_64", "x64", "amd64", "x86", "ia32", "i686", "i386", "aarch64", "arm64", "armv7l", "armv7",
               "armv6", "armhf", "arm", "ppc64le", "ppc64", "s390x", "riscv64", "loong64", "loongarch64", "mips64el",
               "mipsel", "universal")
_ABI = ("gnullvm", "gnueabihf", "musleabihf", "androideabi", "gnux32", "gnu", "musl", "msvc", "eabi")
_PEZZO = "|".join(_SISTEMI + _PROCESSORI + _ABI)
_VARIANTE = re.compile(rf"(?:[-_/](?:{_PEZZO}))+$", re.IGNORECASE)
_SISTEMA_O_PROCESSORE = re.compile(rf"[-_/](?:{'|'.join(_SISTEMI + _PROCESSORI)})(?=[-_/]|$)", re.IGNORECASE)


def radice_piattaforma(nome: str) -> str | None:
    """Il nome senza la parte che dice sistema e processore ("@esbuild/win32-x64" -> "@esbuild",
    "@typescript/typescript-linux-arm64" -> "@typescript/typescript"); None se il nome non finisce cosi'."""
    m = _VARIANTE.search(nome)
    if not m or not m.start() or not _SISTEMA_O_PROCESSORE.search(m.group(0)):
        return None
    return nome[:m.start()]


def _principali(radice: str) -> list[str]:
    """I nomi che puo' avere il pacchetto principale delle varianti, nell'ordine: la radice, il nome senza scope,
    lo scope ("@swc/core" -> @swc/core; "@typescript/typescript" -> typescript; "@esbuild" -> esbuild;
    "@next/swc" -> swc, next)."""
    nomi = [radice]
    if radice.startswith("@"):
        scope, _, resto = radice[1:].partition("/")
        nomi += [n for n in (resto, scope) if n]
    return nomi


def unisci_piattaforme(findings: list[Finding]) -> list[Finding]:
    """Le versioni recenti delle varianti per piattaforma di una stessa release (stesso file, stessa versione,
    stessa radice) diventano una voce sola: quella del pacchetto principale se c'e', se no la prima variante.
    Le varianti restano elencate in una nota."""
    recenti = [f for f in findings if f.rule_id == "versione-recente" and f.package]
    per_nome = {(f.path, f.package, f.version): f for f in recenti}
    gruppi: dict[tuple, list[Finding]] = {}
    for f in recenti:
        radice = radice_piattaforma(f.package or "")
        if radice:
            gruppi.setdefault((f.path, radice, f.version), []).append(f)
    via: set[int] = set()
    for (path, radice, versione), varianti in gruppi.items():
        principale = next((per_nome[(path, n, versione)] for n in _principali(radice) if (path, n, versione) in per_nome),
                          None)
        if principale is None and len(varianti) < 2:
            continue
        varianti = sorted(varianti, key=lambda f: f.package or "")
        if principale is None:
            principale, varianti = varianti[0], varianti[1:]
        elenco = ", ".join(f.package or "" for f in varianti)
        principale.nota(M_("Stessa release pubblicata anche come pacchetti per i singoli sistemi e processori ({n}), "
                           "contati in questa voce: {elenco}", n=len(varianti), elenco=elenco))
        via.update(id(f) for f in varianti)
    return [f for f in findings if id(f) not in via]


def _da_depsdev(deps: list[Dependency], now: datetime, con_registri: bool,
                ctx=None) -> tuple[list[Finding], str]:
    """Da deps.dev: versioni pubblicate da pochi giorni, versioni deprecate, lo stato del progetto su PyPI, quante
    hanno una provenienza firmata; con `con_registri` (online) anche Scorecard e nomi simili."""
    from tcv import depsdev
    voci = depsdev.informazioni([(d.ecosystem, d.name, d.version or "") for d in deps if d.version])
    out: list[Finding] = []
    firmati = 0
    for d in deps:
        info = voci.get(depsdev.chiave(d.ecosystem, d.name, d.version or ""))
        if info:
            firmati += bool(info.get("provenance"))
            _aggiungi_da_depsdev(d, info, now, con_registri, out)
    out = unisci_piattaforme(out)
    if con_registri and ctx is not None and voci:
        gia = {f.package or "" for f in out if f.rule_id in ("progetto-archiviato", "deprecated-package")}
        out += _salute(deps, voci, dirette(ctx, deps), gia)
    nota = (tr("provenienza firmata (SLSA o attestazioni) per {firmati} su {totale}", firmati=firmati,
               totale=len(voci)) if voci else "")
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
                    message=M_("{nome} {versione} esegue uno script quando si installa: con npm install "
                               "--ignore-scripts non parte", nome=nome, versione=info.get('version') or '')))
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
            message=M_("{nome} {versione} e' stata ritirata dagli autori", nome=d.name, versione=d.version)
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
            message=M_("{nome} {versione} e' stata pubblicata da un account diverso dalla versione prima "
                       "({prima} -> {ora}): puo' essere normale, o un account rubato", nome=d.name,
                       versione=d.version, prima=chi_prima, ora=chi)))
    if data.get("deprecated") or (versioni.get(d.version or "", {}) or {}).get("deprecated"):
        out.append(Finding(
            tool="dependencies", rule_id="deprecated-package",
            message=M_("{nome} e' dichiarato deprecato dagli autori", nome=d.name),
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
                message=M_("{nome}: nessuna nuova versione da {anni} anni (ultima {data}): le vulnerabilita' "
                           "future potrebbero non essere corrette", nome=d.name, anni=(now - last).days // 365,
                           data=last.date()),
                severity=Severity.LOW, category=Category.SUPPLY_CHAIN, path=d.source, package=d.name))
    return out, checked


class Dependencies(Tool):
    name = "dependencies"
    description = N_("Interno: licenze, nomi sospetti (typosquatting), pacchetti abbandonati o ritirati")
    builtin = True

    def applicable(self, ctx):
        return bool(ctx.lockfiles or ctx.requirement_files or any(
            f.endswith(("package.json", "go.mod")) for f in ctx.files)), tr("nessun file di dipendenze")

    def relevant(self, ctx):
        from tcv.tools.extra import dependency_files
        return ctx.touches(dependency_files(ctx))

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        deps = collect(ctx)
        notes = fill_licenses(deps, ctx, project_python(ctx.root, cfg.untrusted))
        recenti = _da_depsdev_se_online(deps, ctx, cfg, notes)
        findings = _license_findings(deps) + _typosquat_findings(deps) + recenti + _script_di_installazione(ctx)
        known = sum(1 for d in deps if d.licenses)
        detail = [tr("{n} dipendenze, licenza nota per {noti}", n=len(deps), noti=known)]
        if cfg.deps_online:
            findings = _con_registri(findings, deps, detail)
        else:
            detail.append(tr("controllo online disattivato ([dependencies] online = true)"))
        return findings, "; ".join(detail + notes)


def _da_depsdev_se_online(deps: list[Dependency], ctx: ProjectContext, cfg: Config, notes: list[str]) -> list[Finding]:
    """Licenze e avvisi da deps.dev, se la configurazione permette di chiederli; le note finiscono in `notes`."""
    if not (cfg.licenze_online or cfg.deps_online):
        return []
    if cfg.licenze_online:
        from tcv.deps import fill_licenses_online
        online = fill_licenses_online(deps)
        if online:
            notes.append(tr("licenze di {n} pacchetti da deps.dev", n=online))
    recenti, nota = _da_depsdev(deps, datetime.now(timezone.utc), cfg.deps_online, ctx)
    if nota:
        notes.append(nota)
    return recenti


def _con_registri(findings: list[Finding], deps: list[Dependency], detail: list[str]) -> list[Finding]:
    """[dependencies] online: aggiunge gli avvisi dei registri (PyPI, npm) che non ci sono gia'."""
    extra, checked = online_findings(deps, datetime.now(timezone.utc))
    gia = {(f.rule_id, f.package) for f in findings}
    findings = findings + [f for f in extra if (f.rule_id, f.package) not in gia]
    abbandonati = {f.package for f in findings if f.rule_id == "possibly-abandoned"}
    findings = [f for f in findings if not (f.rule_id == "poco-mantenuto" and f.package in abbandonati)]
    detail.append(tr("controllo online su {n} pacchetti", n=checked))
    return findings
