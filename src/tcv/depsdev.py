"""deps.dev (Open Source Insights, Google): cosa si sa di una versione di un pacchetto.

Licenze, se e' deprecata, quando e' stata pubblicata, se ha una provenienza firmata (SLSA,
attestazioni). Una sola richiesta per tante versioni (versionbatch) e una cache di 30 giorni
nella cartella di TCV: i dati di una versione pubblicata non cambiano quasi mai. Si mandano
solo nomi e versioni di pacchetti pubblici, come fa gia' osv-scanner.
"""

from __future__ import annotations

import json
import time
import urllib.request
from pathlib import Path

from tcv import __version__

URL = "https://api.deps.dev/v3alpha/versionbatch"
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
    out: dict[str, dict] = {}
    mancanti = []
    for eco, nome, ver in pacchetti:
        if eco not in SISTEMI or not ver:
            continue
        k = chiave(eco, nome, ver)
        voce = cache.get(k)
        if voce and adesso - voce.get("t", 0) < GIORNI * 86400:
            out[k] = voce
        else:
            mancanti.append((eco, nome, ver))
    if mancanti and rete:
        for i in range(0, len(mancanti), PER_RICHIESTA):
            gruppo = mancanti[i:i + PER_RICHIESTA]
            corpo: dict = {"requests": [{"versionKey": {"system": SISTEMI[e], "name": n, "version": v}}
                                        for e, n, v in gruppo]}
            for _ in range(20):  # pagine
                try:
                    risposta = _post(corpo)
                except (OSError, ValueError):
                    break
                for r in risposta.get("responses") or []:
                    vk = (r.get("request") or {}).get("versionKey") or {}
                    sistema = next((e for e, s in SISTEMI.items() if s == vk.get("system")), None)
                    v = r.get("version") or {}
                    if not sistema or not v:
                        continue
                    voce = {"t": adesso, "licenses": list(v.get("licenses") or []),
                            "deprecated": bool(v.get("isDeprecated")), "published": v.get("publishedAt"),
                            "provenance": bool(v.get("slsaProvenances") or v.get("attestations"))}
                    k = chiave(sistema, str(vk.get("name")), str(vk.get("version")))
                    cache[k] = out[k] = voce
                if not risposta.get("nextPageToken"):
                    break
                corpo["pageToken"] = risposta["nextPageToken"]
        _scrivi_cache(cache)
    return out
