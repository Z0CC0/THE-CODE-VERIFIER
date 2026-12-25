"""L'eta' dei risultati: quando un problema e' comparso la prima volta, quando e' sparito, se e' tornato, e la sua
scadenza per gravita' (SLA).

Ogni risultato del report porta la data di prima comparsa (`prima_vista`); `report.json` porta in piu' `impronte`
con le impronte che non sono tra i risultati: quelle sparite (`sparito` = la data) e quelle di uno strumento che
questa volta non ha girato, con la data di prima comparsa (`prima`) e cosa erano (gravita', categoria, strumento,
regola, file). Quelle dei risultati non si ripetono: il report di un progetto grande non raddoppia. La scansione
dopo legge tutte e due dal report precedente (quello del confronto, o in mancanza `tcv-report/report.json` del
progetto):

- un'impronta che c'era mantiene la sua data (`prima_vista` del risultato);
- una che c'era, era sparita e ricompare e' un problema **tornato** (`baseline` = `novita` = "tornato"): pesa
  in priorita' come un nuovo e ha la sua sezione nei rapporti;
- una che non c'e' piu' resta, con la data in cui e' sparita, per 400 giorni: serve a riconoscerla se torna e a
  dire quanto ci e' voluto a correggerla (rapporto settimanale).

Un'impronta di uno strumento che questa volta non ha girato (mancante, fallito, saltato) non sparisce: altrimenti
una notte con uno strumento in errore farebbe «risolti» e poi «tornati» tutti i suoi risultati. Lo stesso per i file
fuori da una scansione parziale (--changed).

SLA: un problema di sicurezza attivo (di quelli che contano nel punteggio) ha tempo `[sla]` giorni dalla prima
comparsa per essere corretto: critical 7, high 30, medium 90, low 180. Acceso di default perche' e' solo
un'informazione (la data accanto al risultato); fa fallire il gate solo con `[gate] fail_on_sla = true` o
`--fail-on-sla`.
"""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone

from tcv.models import NUOVI, SECURITY_CATEGORIES, Finding, Status
from tcv.lingua import inglese, tr

SLA_PREDEFINITI = {"critical": 7, "high": 30, "medium": 90, "low": 180}
GIORNI_SPARITI = 400     # un'impronta sparita da piu' tempo si dimentica
MAX_IMPRONTE = 20000     # per report
GIORNI_IN_SCADENZA = 10  # soppressioni, commenti e verdetti che scadono entro tanti giorni: elencati


def oggi_locale() -> date:
    """Il giorno del calendario di questo computer."""
    return datetime.now(timezone.utc).astimezone().date()


def giorno(iso: str | None) -> str:
    """Il giorno del calendario di questo computer per una data ISO (quella di inizio della scansione)."""
    try:
        quando = datetime.fromisoformat(str(iso))
    except (TypeError, ValueError):
        return oggi_locale().isoformat()
    return (quando.astimezone() if quando.tzinfo else quando).date().isoformat()


def _data(testo) -> date | None:
    try:
        return date.fromisoformat(str(testo)[:10])
    except (TypeError, ValueError):
        return None


def _voce(f: Finding, prima: str) -> dict:
    return {"prima": prima, "sparito": None, "gravita": f.severity.value, "categoria": f.category.value,
            "strumento": f.tool, "regola": f.rule_id, "file": f.path, "stato": f.status.value}


def storia(data: dict | None) -> dict[str, dict]:
    """Le impronte di un report: i suoi risultati (un report di una versione precedente non ha `prima_vista`: vale
    la data del report, c'erano almeno da allora) e le `impronte` salvate a parte."""
    if not data:
        return {}
    quando = giorno(data.get("started")) if data.get("started") else None
    out = {}
    for f in data.get("findings") or []:
        fp = f.get("fingerprint") if isinstance(f, dict) else None
        if fp:
            out[fp] = {"prima": f.get("prima_vista") or quando, "sparito": None, "gravita": f.get("severity"),
                       "categoria": f.get("category"), "strumento": f.get("tool"), "regola": f.get("rule_id"),
                       "file": f.get("path"), "stato": f.get("status")}
    imp = data.get("impronte")
    if isinstance(imp, dict):
        out.update({k: dict(v) for k, v in imp.items() if isinstance(v, dict)})
    return out


def da_salvare(impronte: dict[str, dict], findings: list) -> dict[str, dict]:
    """Le impronte da scrivere nel report: quelle che non sono tra i risultati (gli altri hanno gia' prima_vista)."""
    presenti = {f.fingerprint for f in findings if getattr(f, "fingerprint", None)}
    return {k: v for k, v in impronte.items() if k not in presenti}


def _data_del_risultato(f: Finding, v: dict | None, oggi: str, confronto: bool) -> int:
    """Mette `prima_vista` in un risultato dalla sua voce precedente `v`; un nuovo gia' visto e poi sparito diventa
    «tornato» (con `confronto`). Restituisce 1 se e' tornato, altrimenti 0."""
    if v and not v.get("sparito") and v.get("prima"):
        f.prima_vista = str(v["prima"])
        return 0
    f.prima_vista = oggi
    if v and v.get("sparito") and confronto and f.status is Status.ACTIVE and f.baseline == "new":
        f.baseline = "tornato"
        f.notes.append(tr("Tornato: c'era dal {prima}, era sparito il {sparito}", prima=v.get("prima") or "?",
                           sparito=v["sparito"]))
        return 1
    return 0


def _voce_assente(v: dict, oggi: str, limite: date, strumenti_ok: set[str], cambiati: set[str] | None) -> dict | None:
    """La voce di un'impronta che non e' tra i risultati: sparita oggi se lo strumento ha girato sul suo file,
    com'era se no; None se era sparita da prima del `limite` (si dimentica)."""
    if not v.get("sparito"):
        fuori = (cambiati is not None and v.get("file") not in cambiati) or v.get("strumento") not in strumenti_ok
        return v if fuori else {**v, "sparito": oggi}
    if (_data(v["sparito"]) or limite) < limite:
        return None
    return v


def _taglia_impronte(nuove: dict[str, dict]) -> dict[str, dict]:
    """Oltre MAX_IMPRONTE: prima quelle che ci sono, poi le sparite piu' di recente."""
    if len(nuove) <= MAX_IMPRONTE:
        return nuove
    attuali = [kv for kv in nuove.items() if not kv[1].get("sparito")]
    sparite = sorted((kv for kv in nuove.items() if kv[1].get("sparito")), key=lambda kv: str(kv[1]["sparito"]),
                     reverse=True)
    return dict((attuali + sparite)[:MAX_IMPRONTE])


def aggiorna(findings: list[Finding], precedente: dict | None, oggi: str, strumenti_ok: set[str],
             cambiati: set[str] | None = None, confronto: bool = False) -> tuple[dict[str, dict], int]:
    """Mette `prima_vista` nei risultati e restituisce (impronte del nuovo report, quanti sono tornati). Con
    `confronto` (c'e' un report di confronto) un risultato nuovo gia' visto e poi sparito diventa «tornato»."""
    vecchie = storia(precedente)
    nuove: dict[str, dict] = {}
    tornati = 0
    for f in findings:
        if not f.fingerprint:
            continue
        tornati += _data_del_risultato(f, vecchie.get(f.fingerprint), oggi, confronto)
        nuove[f.fingerprint] = _voce(f, f.prima_vista)
    limite = (_data(oggi) or oggi_locale()) - timedelta(days=GIORNI_SPARITI)
    for fp, v in vecchie.items():
        if fp in nuove:
            continue
        voce = _voce_assente(v, oggi, limite, strumenti_ok, cambiati)
        if voce is not None:
            nuove[fp] = voce
    return _taglia_impronte(nuove), tornati


# ---------------------------------------------------------------- SLA
def conta_per_sla(f: Finding) -> bool:
    """Gli SLA valgono per i problemi di sicurezza attivi che contano nel punteggio (non collaudi, esempi, codice
    morto, salvo segreti e dipendenze)."""
    from tcv.scoring import counts
    return f.status is Status.ACTIVE and f.category in SECURITY_CATEGORIES and counts(f)


def assegna_sla(findings: list[Finding], giorni: dict[str, int] | None) -> None:
    """`scade_sla` dei risultati: prima comparsa + i giorni della gravita'. Niente con gli SLA spenti."""
    for f in findings:
        f.scade_sla = None
        n = (giorni or {}).get(f.severity.value)
        prima = _data(f.prima_vista)
        if n and prima and conta_per_sla(f):
            f.scade_sla = (prima + timedelta(days=int(n))).isoformat()


def giorni_alla_scadenza(scade: str | None, oggi: str | date | None = None) -> int | None:
    """Giorni che mancano (0 = scade oggi, negativo = fuori SLA da tanti giorni)."""
    d = _data(scade)
    if d is None:
        return None
    o = oggi if isinstance(oggi, date) else (_data(oggi) if oggi else oggi_locale())
    return (d - (o or oggi_locale())).days


def frase_sla(scade: str | None, oggi: str | date | None = None) -> str:
    n = giorni_alla_scadenza(scade, oggi)
    if n is None:
        return ""
    d = _data(scade)
    if inglese():
        data_en = d.isoformat() if d else str(scade)
        if n < 0:
            return f"past SLA by {-n} day{'' if n == -1 else 's'} (was due {data_en})"
        if n == 0:
            return f"due today ({data_en})"
        return f"due {data_en} (in {n} day{'' if n == 1 else 's'})"
    data_it = d.strftime("%d/%m/%Y") if d else str(scade)
    if n < 0:
        return f"fuori SLA da {-n} giorn{'o' if n == -1 else 'i'} (scadeva il {data_it})"
    if n == 0:
        return f"scade oggi ({data_it})"
    return f"scade il {data_it} (tra {n} giorn{'o' if n == 1 else 'i'})"


def fuori_sla(findings: list[Finding], oggi: str | date | None = None) -> list[Finding]:
    return [f for f in findings if f.scade_sla and (giorni_alla_scadenza(f.scade_sla, oggi) or 0) < 0]


def riassunto_sla(findings: list[Finding], giorni: dict[str, int] | None, oggi: str, avvisa: bool) -> dict:
    con = [f for f in findings if f.scade_sla]
    dist = [giorni_alla_scadenza(f.scade_sla, oggi) for f in con]
    return {"attivo": bool(giorni), "giorni": dict(giorni or {}), "avvisa": avvisa, "con_scadenza": len(con),
            "fuori": sum(1 for n in dist if n is not None and n < 0),
            "entro_7_giorni": sum(1 for n in dist if n is not None and 0 <= n <= 7)}


# ---------------------------------------------------------------- tempo di correzione
def tempi_di_correzione(impronte: dict[str, dict], da: str, a: str) -> dict[str, list[int]]:
    """Per gravita', i giorni tra prima comparsa e sparizione dei problemi di sicurezza attivi spariti tra `da` e
    `a` (date ISO comprese)."""
    out: dict[str, list[int]] = {}
    for v in impronte.values():
        sparito, prima = _data(v.get("sparito")), _data(v.get("prima"))
        if not (sparito and prima) or not (da <= sparito.isoformat() <= a):
            continue
        if v.get("categoria") not in {c.value for c in SECURITY_CATEGORIES} or v.get("stato") != "active":
            continue
        out.setdefault(str(v.get("gravita")), []).append(max(0, (sparito - prima).days))
    return out


def nuovi_o_tornati(f) -> bool:
    """Un risultato da guardare come nuovo (anche un problema tornato)."""
    valore = f.get("baseline") if isinstance(f, dict) else f.baseline
    return valore in NUOVI
