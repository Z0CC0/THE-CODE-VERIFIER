"""`tcv fix` per le dipendenze vulnerabili: solo la correzione sicura, il resto si dice.

Per ogni pacchetto vulnerabile con una versione corretta pubblicata:
- `requirements*.txt` con `nome==versione` -> la versione corretta;
- pnpm (`pnpm-lock.yaml`) -> un `overrides` in `pnpm-workspace.yaml` (o in `package.json`) che tocca solo le
  versioni colpite (`ws@>=8.0.0 <8.23.0: ^8.23.0`), poi `pnpm install --lockfile-only --ignore-scripts`;
- npm (`package-lock.json`) -> lo stesso in `overrides` di `package.json`, poi
  `npm install --package-lock-only --ignore-scripts`;
- Cargo (`Cargo.lock`) -> `cargo update -p nome@versione --precise <corretta>`.

Mai un salto di versione principale (7.x -> 8.x, o 0.3 -> 0.4): puo' cambiare l'API, quindi si
segnala e si lascia a una persona. I comandi aggiornano solo il lockfile e non eseguono gli script
dei pacchetti.
"""

from __future__ import annotations

import json
import re
from pathlib import Path, PurePosixPath

from tcv.lingua import inglese, tr
from tcv.models import Finding


def numeri(v: str) -> tuple[int, ...]:
    """1.2.3-rc1 -> (1, 2, 3): basta per confrontare versioni di rilascio."""
    base = re.split(r"[-+]", (v or "").lstrip("vV="), maxsplit=1)[0]
    return tuple(int(x) for x in re.findall(r"\d+", base))[:4]


def ramo(v: str) -> tuple[int, ...]:
    """La linea compatibile: la versione principale, o 0.minore per le 0.x."""
    n = numeri(v)
    return n[:1] if n[:1] != (0,) else n[:2]


def base_del_ramo(v: str) -> str:
    r = ramo(v)
    return ".".join(str(x) for x in (*r, 0, 0)[:3])


def obiettivi(findings: list[Finding]) -> tuple[dict[tuple[str, str], tuple[str, str, list[str]]], list[str]]:
    """(lockfile, pacchetto) -> (versione attuale, versione corretta piu' alta richiesta, id); e le note."""
    out: dict[tuple[str, str], tuple[str, str, list[str]]] = {}
    senza: dict[tuple[str, str], str] = {}
    for f in findings:
        if not (f.package and f.version and f.path) or f.category.value == "supply-chain":
            continue  # un pacchetto malevolo si toglie, non si aggiorna
        if not f.fixed_in or numeri(f.fixed_in) <= numeri(f.version):
            if f.severity.rank >= 2:  # medium o piu': vale la pena dirlo
                senza[(f.path, f.package)] = tr("{path}: {pacchetto} {versione}: nessuna versione corretta "
                                                "pubblicata ({regola})", path=f.path, pacchetto=f.package,
                                                versione=f.version, regola=f.rule_id)
            continue
        key = (f.path, f.package)
        cur, tgt, ids = out.get(key, (f.version, f.fixed_in, []))
        if numeri(f.fixed_in) > numeri(tgt):
            tgt = f.fixed_in
        out[key] = (cur, tgt, [*ids, f.rule_id])
    # se un altro avviso dello stesso pacchetto ha la correzione, l'aggiornamento la porta comunque
    return out, sorted(n for k, n in senza.items() if k not in out)


_RANGO = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def gruppi(findings: list[Finding], solo_attivi: bool = True) -> list[dict]:
    """Gli avvisi di una stessa versione di un pacchetto, in un gruppo: quanti sono, il piu' grave, la versione che
    li chiude tutti (la piu' alta fra le versioni corrette) e la frase da mostrare. Dal piu' grave."""
    per: dict[tuple[str, str, str], list[Finding]] = {}
    for f in findings:
        if _da_raggruppare(f, solo_attivi):
            per.setdefault((f.path or "", f.package, f.version), []).append(f)
    out = [_gruppo(path, pkg, ver, avvisi) for (path, pkg, ver), avvisi in per.items()]
    return sorted(out, key=lambda g: (-_RANGO[g["gravita"]], -g["avvisi"], g["pacchetto"]))


def _da_raggruppare(f: Finding, solo_attivi: bool) -> bool:
    return bool(f.category.value == "dependency" and f.package and f.version
                and (f.status.value == "active" or not solo_attivi))


def _gruppo(path: str, pkg: str, ver: str, avvisi: list[Finding]) -> dict:
    correzioni = [f.fixed_in for f in avvisi if f.fixed_in and numeri(f.fixed_in) > numeri(ver)]
    obiettivo = max(correzioni, key=numeri) if correzioni else None
    senza = len(avvisi) - len(correzioni)
    peggiore = max(avvisi, key=lambda f: f.severity.rank)
    n = len(avvisi)
    return {"percorso": path, "pacchetto": pkg, "versione": ver, "avvisi": n, "obiettivo": obiettivo,
            "senza_correzione": senza, "gravita": peggiore.severity.value, "peggiore": peggiore,
            "id": [f.rule_id for f in avvisi], "membri": avvisi, "frase": _frase_gruppo(pkg, ver, n, obiettivo, senza)}


def _frase_gruppo(pkg: str, ver: str, n: int, obiettivo: str | None, senza: int) -> str:
    if inglese():
        return _frase_gruppo_en(pkg, ver, n, obiettivo, senza)
    frase = f"{pkg} {ver}: {n} avvis{'o' if n == 1 else 'i'}"
    if obiettivo and not senza:
        frase += f", aggiornare a {obiettivo} " + ("lo chiude" if n == 1 else "li chiude tutti")
    elif obiettivo:
        frase += f", aggiornare a {obiettivo} ne chiude {n - senza} ({senza} senza versione corretta)"
    else:
        frase += ", nessuna versione corretta pubblicata"
    if obiettivo and ramo(obiettivo) != ramo(ver):
        frase += " (cambia la versione principale: da provare)"
    return frase


def _frase_gruppo_en(pkg: str, ver: str, n: int, obiettivo: str | None, senza: int) -> str:
    frase = f"{pkg} {ver}: {n} advisor{'y' if n == 1 else 'ies'}"
    if obiettivo and not senza:
        frase += f", upgrading to {obiettivo} " + ("fixes it" if n == 1 else "fixes them all")
    elif obiettivo:
        frase += f", upgrading to {obiettivo} fixes {n - senza} ({senza} without a fixed version)"
    else:
        frase += ", no fixed version published"
    if obiettivo and ramo(obiettivo) != ramo(ver):
        frase += " (changes the major version: test it)"
    return frase


def _chiave(pacchetto: str, attuale: str, obiettivo: str) -> tuple[str, str]:
    return f"{pacchetto}@>={base_del_ramo(attuale)} <{obiettivo}", f"^{obiettivo}"


def diretta_che_risolve(diretta: str, attuale: str, pacchetto: str, corretta: str, fetch=None) -> str | None:
    """La prima versione della dipendenza diretta (dopo quella installata) che usa una versione corretta del
    pacchetto vulnerabile, o che non lo usa piu': chiesta al registro npm."""
    from tcv import semver
    if fetch is None:
        from tcv.tools.dependencies import _fetch_json as fetch
    from urllib.parse import quote
    dati = fetch(f"https://registry.npmjs.org/{quote(diretta, safe='@')}")
    if not dati:
        return None
    versioni = [v for v in (dati.get("versions") or {}) if (vv := semver.versione(v)) and not vv[3]
                and semver.confronta(v, attuale) > 0]
    if not versioni:
        return tr("{diretta} non ha versioni dopo la {attuale}: va sostituita con un'altra libreria",
                  diretta=diretta, attuale=attuale)
    for v in sorted(versioni, key=lambda x: semver._chiave(semver.versione(x))):  # type: ignore[arg-type]
        info = (dati.get("versions") or {}).get(v) or {}
        intervallo = {**(info.get("dependencies") or {}), **(info.get("optionalDependencies") or {})}.get(pacchetto)
        if intervallo is None:
            return tr("{diretta} {v} non usa piu' {pacchetto}", diretta=diretta, v=v, pacchetto=pacchetto)
        if semver.soddisfa(corretta, intervallo):
            return tr("{diretta} {v} usa {pacchetto} {intervallo}, che comprende la {corretta}",
                      diretta=diretta, v=v, pacchetto=pacchetto, intervallo=intervallo, corretta=corretta)
    return tr("nessuna versione di {diretta} usa una versione corretta di {pacchetto}: va sostituita",
              diretta=diretta, pacchetto=pacchetto)


def proponi(root: Path, findings: list[Finding], Correzione, righe_di) -> tuple[list, list[str]]:
    voluti, note = obiettivi(findings)
    out: list = []
    per_file: dict[str, list[tuple[str, str, str, list[str]]]] = {}
    for (lock, pkg), (cur, tgt, ids) in sorted(voluti.items()):
        if ramo(tgt) != ramo(cur):
            from tcv.catene import catena, spiega_catena
            c = catena(root / lock, pkg, cur)
            risolve = None
            if c and len(c) == 2 and PurePosixPath(lock).name in ("package-lock.json", "pnpm-lock.yaml"):
                diretta, ver_diretta = c[0].rsplit("@", 1)
                risolve = diretta_che_risolve(diretta, ver_diretta, pkg, tgt)
            note.append(tr("{lock}: {pkg} {cur} -> {tgt}: cambia la versione principale (puo' cambiare l'API): "
                           "da fare a mano", lock=lock, pkg=pkg, cur=cur, tgt=tgt)
                        + (f"; {spiega_catena(c)}" if c else "")
                        + (f"; {risolve}" if risolve else ""))
            continue
        per_file.setdefault(lock, []).append((pkg, cur, tgt, ids))
    for lock, voci in per_file.items():
        nome = PurePosixPath(lock).name
        cartella = str(PurePosixPath(lock).parent)
        cartella = "" if cartella == "." else cartella
        if nome.startswith("requirements") and nome.endswith(".txt"):
            out += _requisiti(root, lock, voci, Correzione, righe_di, note)
        elif nome == "pnpm-lock.yaml":
            out += _node(root, cartella, voci, "pnpm", Correzione, righe_di, note)
        elif nome == "package-lock.json":
            out += _node(root, cartella, voci, "npm", Correzione, righe_di, note)
        elif nome == "Cargo.lock":
            for pkg, cur, tgt, ids in voci:
                out.append(Correzione(lock, 0, "", "", "vulnerable-dependency",
                                      f"{pkg} {cur} -> {tgt} ({', '.join(sorted(set(ids)))})",
                                      comando=["cargo", "update", "-p", f"{pkg}@{cur}", "--precise", tgt],
                                      cartella=cartella))
        else:
            for pkg, cur, tgt, _ in voci:
                note.append(tr("{lock}: {pkg} {cur} -> {tgt}: questo tipo di file non si aggiorna da solo, da fare a "
                               "mano", lock=lock, pkg=pkg, cur=cur, tgt=tgt))
    return out, note


def _norm(nome: str) -> str:
    return re.sub(r"[-_.]+", "-", nome).lower()


def _requisiti(root, lock, voci, Correzione, righe_di, note) -> list:
    out = []
    righe = righe_di(root / lock)
    for pkg, cur, tgt, ids in voci:
        for n, riga in enumerate(righe, 1):
            m = re.match(r"^(\s*)([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*==\s*([^\s;#]+)(.*)$", riga)
            if m and _norm(m.group(2)) == _norm(pkg) and m.group(4) == cur:
                nuova = f"{m.group(1)}{m.group(2)}{m.group(3) or ''}=={tgt}{m.group(5)}"
                out.append(Correzione(lock, n, riga, nuova, "vulnerable-dependency",
                                      f"{pkg} {cur} -> {tgt} ({', '.join(sorted(set(ids)))})"))
                break
        else:
            note.append(tr("{lock}: {pkg} {cur}: non e' fissata con == in questo file: da aggiornare nell'ambiente",
                           lock=lock, pkg=pkg, cur=cur))
    return out


def _node(root: Path, cartella: str, voci, gestore: str, Correzione, righe_di, note) -> list:
    base = root / cartella if cartella else root
    rel = (lambda n: f"{cartella}/{n}" if cartella else n)
    nuove = {_chiave(pkg, cur, tgt)[0]: (_chiave(pkg, cur, tgt)[1], pkg, cur, tgt, ids) for pkg, cur, tgt, ids in voci}
    workspace = base / "pnpm-workspace.yaml"
    out: list = []
    if gestore == "pnpm" and workspace.is_file():
        out += _overrides_yaml(rel("pnpm-workspace.yaml"), righe_di(workspace), nuove, Correzione, note)
        if out:  # con minimumReleaseAge la versione corretta uscita ieri resterebbe bloccata
            out += eccezioni_attesa(rel("pnpm-workspace.yaml"), righe_di(workspace), voci, Correzione, note)
    elif (base / "package.json").is_file():
        out += _overrides_json(rel("package.json"), base / "package.json", nuove, gestore, Correzione, note)
    else:
        note.append(tr("{file}: manca: le dipendenze di {cartella} vanno aggiornate a mano",
                       file=rel("package.json"), cartella=cartella or tr("questa cartella")))
        return []
    if out and gestore == "npm" and re.search(r"^\s*min-release-age\s*=", _testo(base / ".npmrc"), re.M):
        note.append(tr("{file}: con min-release-age npm non installa una versione corretta uscita da pochi "
                       "giorni: se l'aggiornamento resta fermo, mettere il pacchetto in min-release-age-exclude",
                       file=rel(".npmrc")))
    if out:
        cmd = (["pnpm", "install", "--lockfile-only", "--ignore-scripts"] if gestore == "pnpm"
               else ["npm", "install", "--package-lock-only", "--ignore-scripts"])
        lock = rel("pnpm-lock.yaml" if gestore == "pnpm" else "package-lock.json")
        out.append(Correzione(lock, 0, "", "", "vulnerable-dependency",
                              tr("il lockfile prende le versioni degli overrides (senza eseguire script)"),
                              comando=cmd, cartella=cartella))
    return out


def _testo(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _gia(pacchetto: str, chiavi) -> bool:
    return any(re.match(rf"^['\"]?{re.escape(pacchetto)}(@|['\"]?\s*$|['\"]?:)", k) for k in chiavi)


def _overrides_yaml(rel: str, righe: list[str], nuove: dict, Correzione, note) -> list:
    inizio = next((i for i, r in enumerate(righe) if re.match(r"^overrides:\s*(#.*)?$", r)), None)
    presenti, rientro = [], "  "
    if inizio is not None:
        for r in righe[inizio + 1:]:
            if r.strip() and not r.startswith((" ", "\t")):
                break
            m = re.match(r"^(\s+)(['\"][^'\"]+['\"]|[^\s:#][^:]*):", r)
            if m:
                rientro = m.group(1)
                presenti.append(m.group(2).strip("'\""))
    righe_nuove = []
    for chiave, (valore, pkg, cur, tgt, _ids) in nuove.items():
        if _gia(pkg, presenti):
            note.append(tr("{rel}: c'e' gia' un override per {pkg}: lasciato com'e' ({cur} -> {tgt} da controllare)",
                           rel=rel, pkg=pkg, cur=cur, tgt=tgt))
            continue
        righe_nuove.append(f'{rientro}"{chiave}": "{valore}"')
    if not righe_nuove:
        return []
    motivo = tr("overrides solo per le versioni colpite: {versioni}", versioni=", ".join(
        f"{v[1]} {v[2]} -> {v[3]}" for k, v in nuove.items() if f'"{k}"' in "".join(righe_nuove)))
    if inizio is not None:
        return [Correzione(rel, inizio + 1, righe[inizio], "\n".join([righe[inizio], *righe_nuove]),
                           "vulnerable-dependency", motivo)]
    ultima = len(righe)
    blocco = "\n".join(["", "# " + tr("versioni corrette di dipendenze vulnerabili (tcv fix)"), "overrides:",
                        *righe_nuove])
    return [Correzione(rel, ultima, righe[-1] if righe else "", (righe[-1] if righe else "") + "\n" + blocco,
                       "vulnerable-dependency", motivo)]


def _overrides_json(rel: str, path: Path, nuove: dict, gestore: str, Correzione, note) -> list:
    try:
        testo = path.read_text(encoding="utf-8")
        dati = json.loads(testo)
    except (OSError, ValueError):
        note.append(tr("{rel}: non e' un JSON leggibile: overrides da aggiungere a mano", rel=rel))
        return []
    contenitore = dati.setdefault("pnpm", {}) if gestore == "pnpm" else dati
    overrides = contenitore.setdefault("overrides", {})
    aggiunte = []
    for chiave, (valore, pkg, cur, tgt, _ids) in nuove.items():
        if _gia(pkg, overrides):
            note.append(tr("{rel}: c'e' gia' un override per {pkg}: lasciato com'e' ({cur} -> {tgt} da controllare)",
                           rel=rel, pkg=pkg, cur=cur, tgt=tgt))
            continue
        overrides[chiave] = valore
        aggiunte.append(f"{pkg} {cur} -> {tgt}")
    if not aggiunte:
        return []
    m = re.search(r"^([ \t]+)\S", testo, re.M)
    rientro = m.group(1) if m else "  "
    nuovo = json.dumps(dati, indent=rientro, ensure_ascii=False) + ("\n" if testo.endswith("\n") else "")
    return [Correzione(rel, 0, testo, nuovo, "vulnerable-dependency",
                       tr("overrides solo per le versioni colpite: {versioni}", versioni=", ".join(aggiunte)))]


# ------------------------------------------------------- tempo d'attesa per le versioni nuove
GIORNI_ATTESA = 7


def _ultima(righe: list[str]) -> tuple[int, str]:
    return len(righe), righe[-1] if righe else ""


def _aggiungi_in_fondo(rel: str, righe: list[str], blocco: list[str], Correzione, motivo: str):
    """Le righe in fondo al file (o un file nuovo, se non c'e')."""
    if not righe:
        return Correzione(rel, 0, "", "\n".join(blocco) + "\n", "dipendenze-senza-attesa", motivo)
    n, ultima = _ultima(righe)
    sep = [""] if ultima.strip() and blocco[0].startswith("[") else []
    return Correzione(rel, n, ultima, "\n".join([*sep, *blocco]), "dipendenze-senza-attesa", motivo,
                      dopo_la_riga=True)


def _dopo_intestazione(rel: str, righe: list[str], intestazione: str, riga_nuova: str, Correzione, motivo: str):
    """Una riga subito sotto una tabella TOML ([tool.uv], [install]); None se la tabella non c'e'."""
    for n, r in enumerate(righe, 1):
        if r.strip() == intestazione:
            return Correzione(rel, n, r, riga_nuova, "dipendenze-senza-attesa", motivo, dopo_la_riga=True)
    return None


def attese(root: Path, findings: list[Finding], Correzione, righe_di, note: list[str]) -> list:
    """`tcv fix` per la regola dipendenze-senza-attesa: una riga che fa aspettare 7 giorni prima di installare una
    versione appena uscita (pnpm, npm, uv, bun) o di proporla (Dependabot)."""
    out: list = []
    motivo = tr("aspettare {giorni} giorni prima di usare una versione appena uscita", giorni=GIORNI_ATTESA)
    for f in findings:
        if f.rule_id != "dipendenze-senza-attesa" or not f.path:
            continue
        nome = PurePosixPath(f.path).name
        cartella = str(PurePosixPath(f.path).parent)
        fa = next((fa for nomi, fa in _ATTESE if nome in nomi), None)
        if fa is not None:
            out += fa(root, f.path, cartella, Correzione, righe_di, note, motivo)
    return out


def _vicino(cartella: str, n: str) -> str:
    return n if cartella == "." else f"{cartella}/{n}"


def _righe_se_c_e(root: Path, rel: str, righe_di) -> list[str]:
    return righe_di(root / rel) if (root / rel).is_file() else []


def _attesa_per_pnpm(root: Path, rel: str, cartella: str, Correzione, righe_di, note: list[str], motivo: str) -> list:
    ws = _vicino(cartella, "pnpm-workspace.yaml")
    return [_aggiungi_in_fondo(ws, _righe_se_c_e(root, ws, righe_di),
                               [f"minimumReleaseAge: {GIORNI_ATTESA * 1440}  # "
                                + tr("minuti: {giorni} giorni", giorni=GIORNI_ATTESA)],
                               Correzione, motivo)]


def _attesa_per_npm(root: Path, rel: str, cartella: str, Correzione, righe_di, note: list[str], motivo: str) -> list:
    npmrc = _vicino(cartella, ".npmrc")
    return [_aggiungi_in_fondo(npmrc, _righe_se_c_e(root, npmrc, righe_di), [f"min-release-age={GIORNI_ATTESA}"],
                               Correzione, motivo)]


def _attesa_per_bun(root: Path, rel: str, cartella: str, Correzione, righe_di, note: list[str], motivo: str) -> list:
    bunfig = _vicino(cartella, "bunfig.toml")
    righe = _righe_se_c_e(root, bunfig, righe_di)
    riga = f"minimumReleaseAge = {GIORNI_ATTESA * 86400}  # " + tr("secondi: {giorni} giorni", giorni=GIORNI_ATTESA)
    return [_dopo_intestazione(bunfig, righe, "[install]", riga, Correzione, motivo)
            or _aggiungi_in_fondo(bunfig, righe, ["[install]", riga], Correzione, motivo)]


def _attesa_per_uv(root: Path, rel: str, cartella: str, Correzione, righe_di, note: list[str], motivo: str) -> list:
    uv_toml = _vicino(cartella, "uv.toml")
    riga = f'exclude-newer = "{GIORNI_ATTESA} days"'
    if (root / uv_toml).is_file():
        return [_aggiungi_in_fondo(uv_toml, righe_di(root / uv_toml), [riga], Correzione, motivo)]
    py = _vicino(cartella, "pyproject.toml")
    if not (root / py).is_file():
        note.append(tr("{rel}: manca pyproject.toml: exclude-newer va scritto a mano in uv.toml", rel=rel))
        return []
    righe = righe_di(root / py)
    return [_dopo_intestazione(py, righe, "[tool.uv]", riga, Correzione, motivo)
            or _aggiungi_in_fondo(py, righe, ["[tool.uv]", riga], Correzione, motivo)]


def _attesa_per_dependabot(root: Path, rel: str, cartella: str, Correzione, righe_di, note: list[str],
                           motivo: str) -> list:
    """Un `cooldown` sotto ogni ecosistema che non ne ha gia' uno."""
    out = []
    righe = righe_di(root / rel)
    for n, r in enumerate(righe, 1):
        m = re.match(r"^(\s*)-(\s*)package-ecosystem:", r)
        if not m:
            continue
        fine = next((k for k in range(n, len(righe)) if re.match(r"^\s*-\s*package-ecosystem:", righe[k])),
                    len(righe))
        if any(re.match(r"^\s+cooldown\s*:", x) for x in righe[n:fine]):
            continue
        rientro = " " * (len(m.group(1)) + 1 + len(m.group(2)))
        out.append(Correzione(rel, n, r, f"{rientro}cooldown:\n{rientro}  default-days: {GIORNI_ATTESA}",
                              "dipendenze-senza-attesa", motivo, dopo_la_riga=True))
    return out


# i file che fanno scattare la regola -> la correzione
_ATTESE = (
    (("pnpm-workspace.yaml", "pnpm-lock.yaml"), _attesa_per_pnpm),
    ((".npmrc", "package-lock.json", "npm-shrinkwrap.json"), _attesa_per_npm),
    (("bunfig.toml", "bun.lock", "bun.lockb"), _attesa_per_bun),
    (("pyproject.toml", "uv.lock"), _attesa_per_uv),
    (("dependabot.yml", "dependabot.yaml"), _attesa_per_dependabot),
)


def _attesa_pnpm(righe: list[str]) -> int | None:
    """I minuti di minimumReleaseAge scritti in pnpm-workspace.yaml, o None."""
    for r in righe:
        m = re.match(r"^minimumReleaseAge\s*:\s*(\d+)", r)
        if m:
            return int(m.group(1))
    return None


def eccezioni_attesa(rel: str, righe: list[str], voci, Correzione, note: list[str], pubblicata=None) -> list:
    """Con minimumReleaseAge in pnpm-workspace.yaml pnpm non installa una versione corretta uscita da poco: la si
    mette in minimumReleaseAgeExclude (solo quella versione esatta, pnpm 10.19 o piu'), cosi' la correzione di
    una vulnerabilita' non resta bloccata dall'attesa."""
    minuti = _attesa_pnpm(righe)
    if not minuti:
        return []
    giovani = _giovani(voci, minuti, _pubblicata_npm if pubblicata is None else pubblicata)
    if not giovani:
        return []
    inizio = next((i for i, r in enumerate(righe) if re.match(r"^minimumReleaseAgeExclude\s*:\s*(#.*)?$", r)), None)
    gia = _gia_escluse(righe, inizio)
    nuove = [g for g in giovani if g not in gia]
    if not nuove:
        return []
    note.append(tr("{rel}: {versioni} uscite da meno di {giorni} giorni: messe in "
                   "minimumReleaseAgeExclude perche' pnpm le installi subito (correzioni di sicurezza)",
                   rel=rel, versioni=", ".join(nuove), giorni=minuti // 1440 or 1))
    righe_nuove = [f'  - "{g}"' for g in nuove]
    motivo = tr("eccezione all'attesa per le versioni corrette uscite da poco")
    if inizio is not None:
        return [Correzione(rel, inizio + 1, righe[inizio], "\n".join(righe_nuove), "vulnerable-dependency", motivo,
                           dopo_la_riga=True)]
    n, ultima = len(righe), righe[-1] if righe else ""
    return [Correzione(rel, n, ultima, "\n".join(["minimumReleaseAgeExclude:", *righe_nuove]), "vulnerable-dependency",
                       motivo, dopo_la_riga=True)]


def _giovani(voci, minuti: int, pubblicata) -> list[str]:
    """pacchetto@versione delle versioni corrette uscite da meno di `minuti` (o di cui non si sa la data)."""
    from datetime import datetime, timezone
    adesso = datetime.now(timezone.utc)
    giovani = []
    for pkg, _cur, tgt, _ids in voci:
        quando = pubblicata(pkg, tgt)
        if quando is None or (adesso - quando).total_seconds() < minuti * 60:
            giovani.append(f"{pkg}@{tgt}")
    return giovani


def _gia_escluse(righe: list[str], inizio: int | None) -> set[str]:
    """Le versioni gia' elencate sotto minimumReleaseAgeExclude (che comincia alla riga `inizio`)."""
    gia: set[str] = set()
    if inizio is None:
        return gia
    for r in righe[inizio + 1:]:
        if r.strip() and not r.startswith((" ", "\t", "-")):
            break
        m = re.match(r"^\s*-\s*['\"]?([^'\"\s#]+)", r)
        if m:
            gia.add(m.group(1))
    return gia


def _pubblicata_npm(pkg: str, versione: str):
    """Quando e' uscita una versione su npm (da deps.dev, con la sua cache), o None se non si sa."""
    from datetime import datetime, timezone

    from tcv import depsdev
    info = depsdev.informazioni([("npm", pkg, versione)]).get(depsdev.chiave("npm", pkg, versione)) or {}
    try:
        t = datetime.fromisoformat(str(info.get("published") or "").replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)
