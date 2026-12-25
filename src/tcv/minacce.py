"""Quanto e' probabile che una vulnerabilita' di una dipendenza venga attaccata davvero.

Due fonti pubbliche, chieste solo con `[dependencies] online = true` e mai per un progetto non fidato:
- EPSS di FIRST (https://www.first.org/epss/): la probabilita', fra 0 e 1, che una CVE venga usata in un attacco nei
  prossimi 30 giorni. Si mandano solo gli id delle CVE, tante per richiesta.
- il catalogo KEV di CISA (Known Exploited Vulnerabilities, CC0): le CVE che qualcuno ha gia' sfruttato davvero. Si
  scarica il file intero (circa 2 MB) e si cerca qui, quindi non parte nessun id.

Cache di 24 ore nella cartella di TCV: i due dati cambiano una volta al giorno.

Effetto sui risultati delle dipendenze: nel KEV la gravita' sale almeno a high e il risultato sale nell'ordine;
EPSS sopra il 10% lo fa salire nell'ordine; EPSS sotto l'1% (e non nel KEV) lo fa scendere di poco nell'ordine,
mai di gravita'. La spinta nell'ordine e' in `scoring.priority`.
"""

from __future__ import annotations

import json
import re
import time
import urllib.parse
import urllib.request
from datetime import date
from pathlib import Path

from tcv import __version__
from tcv.lingua import tr

from tcv.models import Category, Finding, Severity

URL_EPSS = "https://api.first.org/data/v1/epss"
URL_KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
ORE = 24
PER_RICHIESTA = 80          # CVE per richiesta a EPSS (l'indirizzo resta corto)
EPSS_ALTO = 0.10            # sopra: spinta nell'ordine e nota
EPSS_BASSO = 0.01           # sotto (e non nel KEV): piccola riduzione dell'ordine
CVE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)


def _cartella() -> Path:
    from tcv import luoghi
    return luoghi.cache()


def _leggi(nome: str) -> dict:
    try:
        dati = json.loads((_cartella() / nome).read_text(encoding="utf-8"))
        return dati if isinstance(dati, dict) else {}
    except (OSError, ValueError):
        return {}


def _scrivi(nome: str, dati: dict) -> None:
    try:
        p = _cartella() / nome
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(dati, ensure_ascii=False), encoding="utf-8")
        tmp.replace(p)
    except OSError:
        pass


def _get(url: str, massimo: int = 20_000_000) -> dict:
    """GET di un JSON da un indirizzo https fisso (sostituita nei collaudi)."""
    req = urllib.request.Request(url, headers={"User-Agent": f"the-code-verifier/{__version__}",
                                               "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as resp:  # tcv: ignore[B310] indirizzi https fissi
        return json.loads(resp.read(massimo))


def cve_di(f: Finding) -> list[str]:
    """Gli id CVE di un risultato (l'id della regola e gli alias), in maiuscolo e senza doppioni."""
    return sorted({x.upper() for x in [f.rule_id, *f.aliases] if x and CVE.match(x)})


def _epss_in_cache(cve: list[str], cache: dict, adesso: float) -> tuple[dict[str, float], list[str]]:
    """Dalla cache: (le probabilita' ancora valide, le CVE da chiedere)."""
    out: dict[str, float] = {}
    mancanti = []
    for c in sorted({x.upper() for x in cve if CVE.match(x)}):
        voce = cache.get(c)
        if isinstance(voce, dict) and adesso - voce.get("t", 0) < ORE * 3600:
            if voce.get("p") is not None:
                out[c] = float(voce["p"])
        else:
            mancanti.append(c)
    return out, mancanti


def _epss_lette(risposta: dict) -> dict[str, float]:
    """CVE -> probabilita' da una risposta di EPSS; le voci illeggibili si saltano."""
    trovate: dict[str, float] = {}
    for r in risposta.get("data") or []:
        try:
            trovate[str(r.get("cve", "")).upper()] = float(r.get("epss"))
        except (TypeError, ValueError):
            continue
    return trovate


def _epss_dalla_rete(mancanti: list[str], cache: dict, adesso: float, out: dict[str, float]) -> None:
    """Chiede le CVE mancanti a gruppi; mette le risposte in `out` e in `cache`. Alla prima richiesta fallita si
    ferma."""
    for i in range(0, len(mancanti), PER_RICHIESTA):
        gruppo = mancanti[i:i + PER_RICHIESTA]
        try:
            risposta = _get(f"{URL_EPSS}?{urllib.parse.urlencode({'cve': ','.join(gruppo)})}", 5_000_000)
        except (OSError, ValueError):
            break
        trovate = _epss_lette(risposta)
        for c in gruppo:  # anche quelle sconosciute: non si richiedono per 24 ore
            cache[c] = {"t": adesso, "p": trovate.get(c)}
            if c in trovate:
                out[c] = trovate[c]


def epss(cve: list[str], rete: bool = True) -> dict[str, float]:
    """CVE -> probabilita' EPSS. Quelle che EPSS non conosce, o se la rete manca, non ci sono."""
    cache = _leggi("epss.json")
    adesso = time.time()
    out, mancanti = _epss_in_cache(cve, cache, adesso)
    if mancanti and rete:
        _epss_dalla_rete(mancanti, cache, adesso, out)
        _scrivi("epss.json", cache)
    return out


def kev(rete: bool = True) -> dict[str, dict]:
    """CVE -> {"data": quando e' entrata nel catalogo, "ransomware": True se usata dai ransomware}."""
    cache = _leggi("kev.json")
    if cache.get("voci") is not None and time.time() - cache.get("t", 0) < ORE * 3600:
        return cache["voci"]
    if not rete:
        return cache.get("voci") or {}
    try:
        dati = _get(URL_KEV)
    except (OSError, ValueError):
        return cache.get("voci") or {}
    voci = {}
    for v in dati.get("vulnerabilities") or []:
        c = str(v.get("cveID") or "").upper()
        if CVE.match(c):
            voci[c] = {"data": _giorno(v.get("dateAdded")),
                       "ransomware": str(v.get("knownRansomwareCampaignUse") or "").lower() == "known"}
    if voci:
        _scrivi("kev.json", {"t": time.time(), "voci": voci})
    return voci


def _giorno(valore) -> str:
    """La data di ingresso nel catalogo riletta come data vera (AAAA-MM-GG), o "" se non lo e': dalla rete non
    passa altro testo nei risultati."""
    try:
        return date.fromisoformat(str(valore or "")[:10]).isoformat()
    except ValueError:
        return ""


def percentuale(p: float) -> str:
    """0.3412 -> "34,1%" (con la virgola, come si scrive in italiano)."""
    testo = f"{p * 100:.1f}" if p * 100 < 10 else f"{p * 100:.0f}"
    return testo.replace(".", ",") + "%"


def _alza(f: Finding, minimo: Severity, perche: str) -> None:
    """Gravita' almeno `minimo`, tenendo i gradini tolti per il contesto (solo sviluppo, mai chiamata...)."""
    base = f.original_severity or f.severity
    tolti = max(base.rank - f.severity.rank, 0)
    if base.rank >= minimo.rank:
        return
    nuova = minimo.lowered(tolti)
    if nuova.rank <= f.severity.rank:
        return
    if f.original_severity is None:
        f.original_severity = f.severity
    f.severity = nuova
    f.notes.append(tr("Gravita' alzata a {gravita}: {perche}", gravita=nuova.value, perche=perche))


def _segna_kev(f: Finding, nel_kev: list[dict]) -> None:
    """Data di ingresso nel KEV, nota e gravita' almeno high per un risultato gia' sfruttato."""
    voce = min(nel_kev, key=lambda v: v.get("data") or "9999")
    f.kev = voce.get("data") or "si'"
    nota = tr("Gia' sfruttata davvero (catalogo CISA KEV, dal {data})", data=f.kev)
    if any(v.get("ransomware") for v in nel_kev):
        nota += tr(", usata anche dai ransomware")
    f.notes.append(nota + tr(": da aggiornare per prima"))
    _alza(f, Severity.HIGH, tr("la vulnerabilita' e' gia' stata usata in attacchi veri (catalogo CISA KEV)"))


def _segna(f: Finding, probabilita: dict[str, float], catalogo: dict[str, dict]) -> None:
    """EPSS (la piu' alta fra le CVE del risultato) e KEV in un risultato, con le note."""
    cve = cve_di(f)
    valori = [probabilita[c] for c in cve if c in probabilita]
    f.epss = max(valori) if valori else None
    nel_kev = [catalogo[c] for c in cve if c in catalogo]
    if nel_kev:
        _segna_kev(f, nel_kev)
    if f.epss is not None and f.epss >= EPSS_ALTO:
        f.notes.append(tr("Probabilita' di un attacco nei prossimi 30 giorni: {percentuale} "
                          "(EPSS di FIRST): sale nell'ordine", percentuale=percentuale(f.epss)))


def applica(findings: list[Finding], rete: bool = True) -> list[str]:
    """Scrive epss e kev nei risultati delle dipendenze, con le note e la gravita' per il KEV. Restituisce gli
    avvisi da mostrare (fonti non raggiunte)."""
    dipendenze = [f for f in findings if f.category is Category.DEPENDENCY and cve_di(f)]
    if not dipendenze:
        return []
    tutte = sorted({c for f in dipendenze for c in cve_di(f)})
    probabilita = epss(tutte, rete)
    catalogo = kev(rete)
    avvisi = []
    if not catalogo:
        avvisi.append(tr("catalogo CISA KEV non raggiunto: le vulnerabilita' gia' sfruttate non sono segnate"))
    for f in dipendenze:
        _segna(f, probabilita, catalogo)
    return avvisi
