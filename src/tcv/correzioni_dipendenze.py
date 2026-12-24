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
                senza[(f.path, f.package)] = (f"{f.path}: {f.package} {f.version}: nessuna versione corretta "
                                              f"pubblicata ({f.rule_id})")
            continue
        key = (f.path, f.package)
        cur, tgt, ids = out.get(key, (f.version, f.fixed_in, []))
        if numeri(f.fixed_in) > numeri(tgt):
            tgt = f.fixed_in
        out[key] = (cur, tgt, [*ids, f.rule_id])
    # se un altro avviso dello stesso pacchetto ha la correzione, l'aggiornamento la porta comunque
    return out, sorted(n for k, n in senza.items() if k not in out)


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
        return f"{diretta} non ha versioni dopo la {attuale}: va sostituita con un'altra libreria"
    for v in sorted(versioni, key=lambda x: semver._chiave(semver.versione(x))):  # type: ignore[arg-type]
        info = (dati.get("versions") or {}).get(v) or {}
        intervallo = {**(info.get("dependencies") or {}), **(info.get("optionalDependencies") or {})}.get(pacchetto)
        if intervallo is None:
            return f"{diretta} {v} non usa piu' {pacchetto}"
        if semver.soddisfa(corretta, intervallo):
            return f"{diretta} {v} usa {pacchetto} {intervallo}, che comprende la {corretta}"
    return f"nessuna versione di {diretta} usa una versione corretta di {pacchetto}: va sostituita"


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
            note.append(f"{lock}: {pkg} {cur} -> {tgt}: cambia la versione principale (puo' cambiare l'API): "
                        "da fare a mano" + (f"; {spiega_catena(c)}" if c else "")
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
                note.append(f"{lock}: {pkg} {cur} -> {tgt}: questo tipo di file non si aggiorna da solo, da fare a mano")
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
            note.append(f"{lock}: {pkg} {cur}: non e' fissata con == in questo file: da aggiornare nell'ambiente")
    return out


def _node(root: Path, cartella: str, voci, gestore: str, Correzione, righe_di, note) -> list:
    base = root / cartella if cartella else root
    rel = (lambda n: f"{cartella}/{n}" if cartella else n)
    nuove = {_chiave(pkg, cur, tgt)[0]: (_chiave(pkg, cur, tgt)[1], pkg, cur, tgt, ids) for pkg, cur, tgt, ids in voci}
    workspace = base / "pnpm-workspace.yaml"
    out: list = []
    if gestore == "pnpm" and workspace.is_file():
        out += _overrides_yaml(rel("pnpm-workspace.yaml"), righe_di(workspace), nuove, Correzione, note)
    elif (base / "package.json").is_file():
        out += _overrides_json(rel("package.json"), base / "package.json", nuove, gestore, Correzione, note)
    else:
        note.append(f"{rel('package.json')}: manca: le dipendenze di {cartella or 'questa cartella'} vanno aggiornate a mano")
        return []
    if out:
        cmd = (["pnpm", "install", "--lockfile-only", "--ignore-scripts"] if gestore == "pnpm"
               else ["npm", "install", "--package-lock-only", "--ignore-scripts"])
        lock = rel("pnpm-lock.yaml" if gestore == "pnpm" else "package-lock.json")
        out.append(Correzione(lock, 0, "", "", "vulnerable-dependency",
                              "il lockfile prende le versioni degli overrides (senza eseguire script)",
                              comando=cmd, cartella=cartella))
    return out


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
            note.append(f"{rel}: c'e' gia' un override per {pkg}: lasciato com'e' ({cur} -> {tgt} da controllare)")
            continue
        righe_nuove.append(f'{rientro}"{chiave}": "{valore}"')
    if not righe_nuove:
        return []
    motivo = "overrides solo per le versioni colpite: " + ", ".join(
        f"{v[1]} {v[2]} -> {v[3]}" for k, v in nuove.items() if f'"{k}"' in "".join(righe_nuove))
    if inizio is not None:
        return [Correzione(rel, inizio + 1, righe[inizio], "\n".join([righe[inizio], *righe_nuove]),
                           "vulnerable-dependency", motivo)]
    ultima = len(righe)
    blocco = "\n".join(["", "# versioni corrette di dipendenze vulnerabili (tcv fix)", "overrides:", *righe_nuove])
    return [Correzione(rel, ultima, righe[-1] if righe else "", (righe[-1] if righe else "") + "\n" + blocco,
                       "vulnerable-dependency", motivo)]


def _overrides_json(rel: str, path: Path, nuove: dict, gestore: str, Correzione, note) -> list:
    try:
        testo = path.read_text(encoding="utf-8")
        dati = json.loads(testo)
    except (OSError, ValueError):
        note.append(f"{rel}: non e' un JSON leggibile: overrides da aggiungere a mano")
        return []
    contenitore = dati.setdefault("pnpm", {}) if gestore == "pnpm" else dati
    overrides = contenitore.setdefault("overrides", {})
    aggiunte = []
    for chiave, (valore, pkg, cur, tgt, _ids) in nuove.items():
        if _gia(pkg, overrides):
            note.append(f"{rel}: c'e' gia' un override per {pkg}: lasciato com'e' ({cur} -> {tgt} da controllare)")
            continue
        overrides[chiave] = valore
        aggiunte.append(f"{pkg} {cur} -> {tgt}")
    if not aggiunte:
        return []
    m = re.search(r"^([ \t]+)\S", testo, re.M)
    rientro = m.group(1) if m else "  "
    nuovo = json.dumps(dati, indent=rientro, ensure_ascii=False) + ("\n" if testo.endswith("\n") else "")
    return [Correzione(rel, 0, testo, nuovo, "vulnerable-dependency",
                       "overrides solo per le versioni colpite: " + ", ".join(aggiunte))]
