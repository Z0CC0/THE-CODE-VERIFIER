"""deps.dev (Open Source Insights, Google): cosa si sa di una versione di un pacchetto.

Licenze, se e' deprecata, quando e' stata pubblicata, se ha una provenienza firmata (SLSA,
attestazioni), lo stato del progetto su PyPI (archiviato, deprecato, in quarantena) e il
repository sorgente. Una sola richiesta per tante versioni (versionbatch) e una cache di 30 giorni
nella cartella di TCV: i dati di una versione pubblicata non cambiano quasi mai. Si mandano
solo nomi e versioni di pacchetti pubblici, come fa gia' osv-scanner.

Con `[dependencies] online = true`, in piu': il punteggio OpenSSF Scorecard del repository
sorgente (projectbatch, solo repository che deps.dev stesso collega a un pacchetto pubblico) e i
pacchetti con un nome simile con i loro scaricamenti (similarlyNamedPackages, downloadStats),
chiesti solo per i pacchetti che deps.dev conosce (quindi pubblici).
"""

from __future__ import annotations

import json
import re
import time
import urllib.parse
import urllib.request
from pathlib import Path

from tcv import __version__

BASE = "https://api.deps.dev/v3alpha"
URL = f"{BASE}/versionbatch"
VERSIONE = 2  # le voci della cache scritte prima (senza stato e repository) si richiedono
SISTEMI = {"npm": "NPM", "pypi": "PYPI", "cargo": "CARGO", "golang": "GO", "maven": "MAVEN", "nuget": "NUGET"}
GIORNI = 30
PER_RICHIESTA = 1000


def _cache() -> Path:
    from tcv import luoghi
    return luoghi.cache() / "depsdev.json"


def _leggi_cache() -> dict:
    try:
        dati = json.loads(_cache().read_text(encoding="utf-8"))
        return dati if isinstance(dati, dict) else {}
    except (OSError, ValueError):
        return {}


def _scrivi_cache(dati: dict) -> None:
    try:
        p = _cache()
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(dati, ensure_ascii=False), encoding="utf-8")
        tmp.replace(p)
    except OSError:
        pass


def _post(corpo: dict) -> dict:
    req = urllib.request.Request(URL, data=json.dumps(corpo).encode(), method="POST", headers={
        "Content-Type": "application/json", "User-Agent": f"the-code-verifier/{__version__}"})
    with urllib.request.urlopen(req, timeout=60) as resp:  # tcv: ignore[B310] indirizzo https fisso
        return json.loads(resp.read(50_000_000))


def chiave(ecosistema: str, nome: str, versione: str) -> str:
    return f"{ecosistema}|{nome}|{versione}"


def informazioni(pacchetti: list[tuple[str, str, str]], rete: bool = True) -> dict[str, dict]:
    """(ecosistema, nome, versione) -> {licenses, deprecated, published, provenance}. Quelli che deps.dev non
    conosce, o se la rete manca, semplicemente non ci sono."""
    cache = _leggi_cache()
    adesso = time.time()
    out, mancanti = _versioni_in_cache(pacchetti, cache, adesso)
    if mancanti and rete:
        for i in range(0, len(mancanti), PER_RICHIESTA):
            gruppo = mancanti[i:i + PER_RICHIESTA]
            corpo: dict = {"requests": [{"versionKey": {"system": SISTEMI[e], "name": n, "version": v}}
                                        for e, n, v in gruppo]}
            for risposta in _pagine(_post, corpo):
                _leggi_versioni(risposta, adesso, cache, out)
        _scrivi_cache(cache)
    return out


def _versioni_in_cache(pacchetti: list[tuple[str, str, str]], cache: dict,
                       adesso: float) -> tuple[dict[str, dict], list[tuple[str, str, str]]]:
    """Le voci ancora valide della cache, e i pacchetti da chiedere (solo ecosistemi noti, con la versione)."""
    out: dict[str, dict] = {}
    mancanti = []
    for eco, nome, ver in pacchetti:
        if eco not in SISTEMI or not ver:
            continue
        k = chiave(eco, nome, ver)
        voce = cache.get(k)
        if voce and voce.get("v") == VERSIONE and adesso - voce.get("t", 0) < GIORNI * 86400:
            out[k] = voce
        else:
            mancanti.append((eco, nome, ver))
    return out, mancanti


def _pagine(manda, corpo: dict):
    """Le risposte di una richiesta a pagine (al massimo 20); si ferma senza errore se la rete manca."""
    for _ in range(20):  # pagine
        try:
            risposta = manda(corpo)
        except (OSError, ValueError):
            return
        yield risposta
        if not risposta.get("nextPageToken"):
            return
        corpo["pageToken"] = risposta["nextPageToken"]


def _leggi_versioni(risposta: dict, adesso: float, cache: dict, out: dict) -> None:
    for r in risposta.get("responses") or []:
        vk = (r.get("request") or {}).get("versionKey") or {}
        sistema = next((e for e, s in SISTEMI.items() if s == vk.get("system")), None)
        v = r.get("version") or {}
        if not sistema or not v:
            continue
        k = chiave(sistema, str(vk.get("name")), str(vk.get("version")))
        cache[k] = out[k] = _voce_versione(v, adesso)


def _voce_versione(v: dict, adesso: float) -> dict:
    stato = v.get("projectStatus") or {}
    return {"t": adesso, "v": VERSIONE, "licenses": list(v.get("licenses") or []),
            "deprecated": bool(v.get("isDeprecated")), "published": v.get("publishedAt"),
            "provenance": bool(v.get("slsaProvenances") or v.get("attestations")),
            "status": str(stato.get("status") or "").lower() or None,
            "status_reason": str(stato.get("reason") or "")[:300] or None,
            "project": _repository(v.get("relatedProjects") or [])}


def _repository(collegati: list) -> str | None:
    """Il repository sorgente (github.com/utente/nome) che deps.dev collega alla versione."""
    for r in collegati:
        if isinstance(r, dict) and r.get("relationType") == "SOURCE_REPO":
            pid = str((r.get("projectKey") or {}).get("id") or "")
            if re.fullmatch(r"(github\.com|gitlab\.com|bitbucket\.org)/[\w.-]+/[\w.-]+", pid):
                return pid
    return None


def _cache_di(nome: str) -> Path:
    from tcv import luoghi
    return luoghi.cache() / nome


def _leggi_file(nome: str) -> dict:
    try:
        dati = json.loads(_cache_di(nome).read_text(encoding="utf-8"))
        return dati if isinstance(dati, dict) else {}
    except (OSError, ValueError):
        return {}


def _scrivi_file(nome: str, dati: dict) -> None:
    try:
        p = _cache_di(nome)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(dati, ensure_ascii=False), encoding="utf-8")
        tmp.replace(p)
    except OSError:
        pass


def _get(percorso: str) -> dict:
    req = urllib.request.Request(f"{BASE}/{percorso}", headers={"User-Agent": f"the-code-verifier/{__version__}"})
    with urllib.request.urlopen(req, timeout=30) as resp:  # tcv: ignore[B310] indirizzo https fisso
        return json.loads(resp.read(5_000_000))


GIORNI_PROGETTI = 7


def progetti(ids: list[str], rete: bool = True) -> dict[str, dict]:
    """repository -> {"punteggio": Scorecard da 0 a 10 o None, "mantenuto": il controllo Maintained o None}."""
    cache = _leggi_file("depsdev-progetti.json")
    adesso = time.time()
    out: dict[str, dict] = {}
    mancanti = []
    for pid in sorted(set(ids)):
        voce = cache.get(pid)
        if voce and adesso - voce.get("t", 0) < GIORNI_PROGETTI * 86400:
            out[pid] = voce
        else:
            mancanti.append(pid)
    if mancanti and rete:
        for i in range(0, len(mancanti), PER_RICHIESTA):
            corpo: dict = {"requests": [{"projectKey": {"id": pid}} for pid in mancanti[i:i + PER_RICHIESTA]]}
            for risposta in _pagine(lambda c: _post_a("projectbatch", c), corpo):
                _leggi_progetti(risposta, adesso, cache, out)
        _scrivi_file("depsdev-progetti.json", cache)
    return out


def _leggi_progetti(risposta: dict, adesso: float, cache: dict, out: dict) -> None:
    for r in risposta.get("responses") or []:
        pid = str(((r.get("request") or {}).get("projectKey") or {}).get("id") or "")
        sc = (r.get("project") or {}).get("scorecard") or {}
        controlli = {str(c.get("name")): c.get("score") for c in sc.get("checks") or [] if isinstance(c, dict)}
        voce = {"t": adesso, "punteggio": sc.get("overallScore"), "mantenuto": controlli.get("Maintained"),
                "data": sc.get("date")}
        if pid:
            cache[pid] = out[pid] = voce


def _post_a(metodo: str, corpo: dict) -> dict:
    req = urllib.request.Request(f"{BASE}/{metodo}", data=json.dumps(corpo).encode(), method="POST", headers={
        "Content-Type": "application/json", "User-Agent": f"the-code-verifier/{__version__}"})
    with urllib.request.urlopen(req, timeout=60) as resp:  # tcv: ignore[B310] indirizzo https fisso
        return json.loads(resp.read(50_000_000))


def _scaricamenti(sistema: str, nome: str) -> int | None:
    """Scaricamenti degli ultimi 30 giorni (npm, PyPI) o di sempre (Cargo, NuGet), come li dice il registro."""
    try:
        d = _get(f"systems/{sistema}/packages/{urllib.parse.quote(nome, safe='')}:downloadStats")
    except (OSError, ValueError):
        return None
    for campo in ("downloads30Days", "totalDownloads"):
        try:
            return int(d.get(campo) or "")
        except (TypeError, ValueError):
            continue
    return None


def simili(ecosistema: str, nome: str, rete: bool = True) -> dict:
    """{"scaricamenti": del pacchetto, "simili": [(nome, scaricamenti), ...]} dei pacchetti con un nome simile."""
    sistema = SISTEMI.get(ecosistema)
    if not sistema:
        return {}
    cache = _leggi_file("depsdev-simili.json")
    k = f"{ecosistema}|{nome}"
    voce = cache.get(k)
    if voce and time.time() - voce.get("t", 0) < GIORNI * 86400:
        return voce
    if not rete:
        return {}
    try:
        d = _get(f"systems/{sistema}/packages/{urllib.parse.quote(nome, safe='')}:similarlyNamedPackages")
        nomi = [str((p.get("packageKey") or {}).get("name") or "") for p in d.get("packages") or []][:5]
        voce = {"t": time.time(), "scaricamenti": _scaricamenti(sistema, nome) if nomi else None,
                "simili": [[n, _scaricamenti(sistema, n)] for n in nomi if n]}
    except (OSError, ValueError):
        return {}
    cache[k] = voce
    _scrivi_file("depsdev-simili.json", cache)
    return voce
