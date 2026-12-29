"""Cio' che TCV fa da solo sui progetti seguiti.

- **Istantanee** (`progetti/storico/AAAA-MM-GG.json`, una al giorno): punteggi e problemi di sicurezza di ogni
  progetto dopo ogni verifica; servono per «cosa e' cambiato da ieri» nel cruscotto, per il rapporto
  settimanale e per sapere quali problemi gravi sono nuovi.
- **Giro di ogni notte** (`tcv progetti notte`): verifica tutti i progetti uno alla volta e salva subito i
  risultati di ognuno, con lo stato del giro in `progetti/giro.json`: se il computer si spegne a meta', il giro
  dopo riparte da dove si era fermato.
- **Attivita' dell'Utilita' di pianificazione di Windows** (`tcv progetti pianifica`): lancia il giro ogni notte,
  appena possibile se a quell'ora il computer era spento, e all'accesso se un giro era rimasto a meta'.
- **Notifica su Telegram** dei problemi gravi nuovi (e tornati), solo se configurata (`notifiche.json` nella
  cartella di TCV, mai nei progetti, mai nei report, mai nei log); con la stessa configurazione, l'avviso del giorno
  prima per i problemi di sicurezza che escono dallo SLA (`[sla] avvisa = false` nel .tcv.toml del progetto lo
  spegne).
- **Rapporto settimanale** (`progetti/settimanali/AAAA-Www.md` e `.html`).
- **Rapporti per le chat dei progetti** (`progetti/rapporti/<progetto>.md`): uno per progetto con novita', con
  solo cio' che riguarda quel progetto, pronto da inoltrare.
"""

from __future__ import annotations

import json
import os
import re
import sys
import tempfile
from collections.abc import Callable
from datetime import date, datetime, timedelta, timezone
from html import escape
from pathlib import Path

from tcv.lingua import N_, inglese, tr, tr_n
from tcv import progetti
from tcv.voto import avviso, in_cento, non_valutabile, numero, parziale, valore

SCHEMA = 1
SICUREZZA = ("security", "secret", "dependency", "supply-chain")
GRAVI = ("critical", "high")
_RANGO = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
MAX_PROBLEMI = 500          # per progetto in un'istantanea
GIORNI_STORICO = 400        # le istantanee piu' vecchie si cancellano
ORE_RIPRESA = 36            # un giro rimasto a meta' da meno di tante ore riparte da dove era
NOME_ATTIVITA = "THE CODE VERIFIER - verifica notturna"


def adesso_utc() -> datetime:
    return datetime.now(timezone.utc)


def giorno_locale(quando: datetime | None = None) -> date:
    """Il giorno del calendario di questo computer (per «ieri» e «la settimana»)."""
    return (quando or adesso_utc()).astimezone().date()


def _scrivi_json(path: Path, dati) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(dati, indent=2, ensure_ascii=False) + "\n")
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _scrivi_testo(path: Path, testo: str) -> Path:
    from tcv.report import _atomic_write
    _atomic_write(path, testo)
    return path


def _leggi_json(path: Path) -> dict | None:
    try:
        dati = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(dati, dict):
        return None
    s = dati.get("schema", 1)
    if isinstance(s, bool) or not isinstance(s, (int, float)) or s > SCHEMA:
        return None
    return dati


def nome_file(nome: str, pid: str) -> str:
    """Un nome di file sicuro per un progetto: <nome>__<id corto> (lettere, cifre, _ e -)."""
    base = re.sub(r"[^A-Za-z0-9_-]+", "_", str(nome)).strip("_")[:40] or "progetto"
    return f"{base}__{pid[:8]}"


# ---------------------------------------------------------------- istantanee
def cartella_storico() -> Path:
    return progetti.cartella() / "storico"


def problemi(dove: Path) -> dict[str, list]:
    """I problemi di sicurezza attivi dell'ultima verifica di un progetto (dal suo report), per impronta:
    [gravita, categoria, strumento, regola, file, riga, messaggio, prima comparsa, scadenza SLA, novita'] e, se
    c'e', il messaggio in inglese.
    Senza quelli informativi e senza quelli nei collaudi che non contano."""
    try:
        data = json.loads((dove / "tcv-report" / "report.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    out: dict[str, list] = {}
    for f in data.get("findings", []):
        if f.get("status") != "active" or f.get("category") not in SICUREZZA or f.get("severity") == "info":
            continue
        if f.get("in_test") and f.get("category") == "security":
            continue
        if not f.get("fingerprint") or len(out) >= MAX_PROBLEMI:
            continue
        out[f["fingerprint"]] = [f.get("severity"), f.get("category"), f.get("tool"), f.get("rule_id"),
                                 f.get("path"), f.get("line"), " ".join(str(f.get("message") or "").split())[:160],
                                 f.get("prima_vista"), f.get("scade_sla"), f.get("baseline")]
        if f.get("message_en"):  # il messaggio in inglese, per mostrarlo in inglese (vedi _problema)
            out[f["fingerprint"]].append(" ".join(str(f["message_en"]).split())[:160])
    return out


def istantanea(elenco: list[dict], righe: dict[str, dict], quando: datetime | None = None) -> dict:
    """Lo stato di tutti i progetti adesso, dai loro report."""
    quando = quando or adesso_utc()
    fam = progetti.famiglie(elenco)
    voci = {}
    for p in elenco:
        r = righe.get(p["id"]) or {}
        if r.get("verificato") is None:
            continue
        voci[p["id"]] = {"nome": p["nome"], "famiglia": fam.get(p["id"]), "sicurezza": r.get("sicurezza"),
                         "security_state": r.get("security_state"), "difetti": r.get("difetti"), "attivi": r.get("attivi"), "gravi": r.get("gravi"),
                         "verificato": r.get("verificato"), "problemi": problemi(progetti.dati(p)),
                         "avvisa_sla": r.get("avvisa_sla", True) is not False}
    return {"schema": SCHEMA, "data": quando.isoformat(timespec="seconds"),
            "giorno": giorno_locale(quando).isoformat(), "progetti": voci}


def salva_istantanea(snap: dict) -> Path:
    """Salva l'istantanea del giorno (l'ultima del giorno sostituisce le altre) e toglie quelle troppo vecchie."""
    cartella = cartella_storico()
    path = cartella / f"{snap['giorno']}.json"
    _scrivi_json(path, snap)
    limite = (date.fromisoformat(snap["giorno"]) - timedelta(days=GIORNI_STORICO)).isoformat()
    for vecchia in cartella.glob("*.json"):
        if vecchia.stem < limite and re.fullmatch(r"\d{4}-\d{2}-\d{2}", vecchia.stem):
            vecchia.unlink(missing_ok=True)
    return path


def giorni_salvati() -> list[str]:
    cartella = cartella_storico()
    if not cartella.is_dir():
        return []
    return sorted(f.stem for f in cartella.glob("*.json") if re.fullmatch(r"\d{4}-\d{2}-\d{2}", f.stem))


def leggi_istantanea(giorno: str) -> dict | None:
    return _leggi_json(cartella_storico() / f"{giorno}.json")


def precedente(prima_di: date) -> dict | None:
    """L'istantanea piu' recente di un giorno precedente a `prima_di`."""
    for g in reversed(giorni_salvati()):
        if g < prima_di.isoformat():
            snap = leggi_istantanea(g)
            if snap:
                return snap
    return None


def di_una_settimana_fa(oggi: date) -> dict | None:
    """L'istantanea di 7 giorni fa (o la piu' recente prima); se non ce n'e', la piu' vecchia di un giorno prima."""
    giorni = [g for g in giorni_salvati() if g < oggi.isoformat()]
    entro = [g for g in giorni if g <= (oggi - timedelta(days=7)).isoformat()]
    for g in reversed(entro) if entro else giorni[:1]:
        snap = leggi_istantanea(g)
        if snap:
            return snap
    return None


def _problema(fp: str, v: list) -> dict:
    """Una voce di istantanea come dizionario (le istantanee vecchie hanno solo i primi sette campi)."""
    extra = list(v[7:10]) + [None] * (3 - len(v[7:10]))
    messaggio = v[10] if inglese() and len(v) > 10 and v[10] else v[6]
    return {"impronta": fp, "gravita": v[0], "categoria": v[1], "strumento": v[2], "regola": v[3], "file": v[4],
            "riga": v[5], "messaggio": messaggio, "prima_vista": extra[0], "scade_sla": extra[1], "novita": extra[2]}


def _ordina(problemi_: list[dict]) -> list[dict]:
    return sorted(problemi_, key=lambda x: (-_RANGO.get(str(x["gravita"]), 0), str(x["file"]), x["riga"] or 0))


def _prima_e_dopo(prima: dict | None, dopo: dict, chiave: str) -> list:
    return [(prima or {}).get(chiave), dopo.get(chiave)]


def cambi_progetto(prima: dict | None, dopo: dict) -> dict:
    """Cosa e' cambiato in un progetto tra due voci di istantanea."""
    dp = dopo.get("problemi") or {}
    pp = (prima or {}).get("problemi") or {} if prima is not None else dp  # progetto appena aggiunto: niente di nuovo
    comparsi = [_problema(fp, v) for fp, v in dp.items() if fp not in pp]
    return {"nome": dopo.get("nome"), "famiglia": dopo.get("famiglia"),
            "sicurezza": _prima_e_dopo(prima, dopo, "sicurezza"),
            "security_state": _prima_e_dopo(prima, dopo, "security_state"),
            "difetti": _prima_e_dopo(prima, dopo, "difetti"),
            "gravi": _prima_e_dopo(prima, dopo, "gravi"),
            "nuovi": _ordina([x for x in comparsi if x["novita"] != "tornato"]),
            "tornati": _ordina([x for x in comparsi if x["novita"] == "tornato"]),
            "risolti": _ordina([_problema(fp, v) for fp, v in pp.items() if fp not in dp]),
            "nuovo_progetto": prima is None}


def ha_novita(c: dict) -> bool:
    return bool(c["nuovi"] or c.get("tornati") or c["risolti"] or c["sicurezza"][0] != c["sicurezza"][1]
                or c["difetti"][0] != c["difetti"][1] or _stato_cambiato(c))


def _stato_cambiato(c: dict) -> bool:
    """Il voto e' diventato parziale o non valutabile, o e' tornato intero (con uno stato di prima che lo sapeva)."""
    a, b = c.get("security_state") or (None, None)
    return a is not None and b is not None and a != b


def cambi(prima: dict | None, dopo: dict) -> dict:
    """Cosa e' cambiato tra due istantanee: un elemento per ogni progetto con novita'."""
    pv = (prima or {}).get("progetti") or {}
    dv = dopo.get("progetti") or {}
    elenco = []
    for pid, voce in dv.items():
        c = cambi_progetto(pv.get(pid), voce) if prima else None
        if c and (ha_novita(c) or c["nuovo_progetto"]):
            elenco.append({"id": pid, **c})
    elenco.sort(key=lambda c: (-len([x for x in c["nuovi"] + c["tornati"] if x["gravita"] in GRAVI]),
                               -len(c["nuovi"]) - len(c["tornati"]), str(c["nome"]).lower()))
    return {"da": (prima or {}).get("data"), "giorno": (prima or {}).get("giorno"), "progetti": elenco,
            "tolti": sorted(v.get("nome") for pid, v in pv.items() if pid not in dv),
            "senza_confronto": prima is None}


def cambi_da_ieri(elenco: list[dict], righe: dict[str, dict], quando: datetime | None = None) -> dict:
    """Lo stato di adesso (dai report) confrontato con l'ultima istantanea di un giorno precedente."""
    quando = quando or adesso_utc()
    return cambi(precedente(giorno_locale(quando)), istantanea(elenco, righe, quando))


# ---------------------------------------------------------------- testi brevi
def riga_problema(x: dict, con_spiega: bool = True) -> str:
    dove = f"{x['file']}:{x['riga']}" if x.get("riga") else str(x.get("file") or "-")
    spiega = f"  (tcv spiega {x['impronta'][:8]})" if con_spiega else ""
    tornato = tr(" [tornato]") if x.get("novita") == "tornato" else ""
    return f"{x['gravita']}{tornato} {dove} {x['messaggio']} ({x['strumento']} {x['regola']}){spiega}"


def _freccia(coppia: list) -> str:
    a, b = coppia
    if b is None:
        return "-"
    if a is None or a == b:
        return f"{b}"
    return tr("{b} (era {a})", a=a, b=b)


def freccia_voto(c: dict, scritto=numero) -> str:
    """Il voto di sicurezza adesso e, se e' cambiato, com'era: «85 (parziale), era 90», «non valutabile, era 100»."""
    a, b = (scritto({"sicurezza": v, "security_state": s})
            for v, s in zip(c["sicurezza"], c.get("security_state") or (None, None), strict=True))
    if a in ("-", b):
        return b
    return tr("{b}, era {a}", a=a, b=b) if "security_state" in c and c["security_state"][1] not in (None, "full") else \
        tr("{b} (era {a})", a=a, b=b)


# ---------------------------------------------------------------- Telegram
def file_notifiche() -> Path:
    from tcv import luoghi
    return luoghi.base() / "notifiche.json"


def leggi_notifiche() -> dict:
    return _leggi_json(file_notifiche()) or {}


def scrivi_notifiche(cfg: dict) -> Path:
    path = file_notifiche()
    _scrivi_json(path, {"schema": SCHEMA, **{k: v for k, v in cfg.items() if k != "schema"}})
    if os.name != "nt":
        path.chmod(0o600)  # il token e' una password: solo chi lo ha scritto lo legge
    return path


def configurata(cfg: dict) -> bool:
    t = cfg.get("telegram") or {}
    return bool(t.get("token") and t.get("chat")) and cfg.get("attive", True) is not False


def riassunto_notifiche(cfg: dict) -> dict:
    """Cosa si puo' mostrare della configurazione: mai il token."""
    t = cfg.get("telegram") or {}
    # telegram: un valore fisso (inglese) nei dati; il testo di notifications.read lo dice a parole
    return {"telegram": "configured" if t.get("token") and t.get("chat") else "not configured",
            "chat": t.get("chat") or None, "attive": cfg.get("attive", True) is not False,
            "file": str(file_notifiche())}


def nascondi(testo: str, token: str | None) -> str:
    return testo.replace(token, "***") if token else testo


_INVIA: Callable[[dict, str], None] | None = None  # i collaudi mettono qui un invio finto


def invia_telegram(cfg: dict, testo: str) -> None:
    """Manda un messaggio alla chat configurata. Solleva RuntimeError (senza il token nel testo) se non riesce."""
    if _INVIA is not None:
        _INVIA(cfg, testo)
        return
    if os.environ.get("PYTEST_CURRENT_TEST"):
        raise RuntimeError("collaudo: invio vero su Telegram vietato")
    import urllib.error
    import urllib.parse
    import urllib.request
    t = cfg.get("telegram") or {}
    token = str(t.get("token") or "")
    if not re.fullmatch(r"\d+:[A-Za-z0-9_-]+", token):
        raise RuntimeError(tr("il token non ha la forma di un token di bot di Telegram (numero:lettere)"))
    corpo = urllib.parse.urlencode({"chat_id": str(t.get("chat")), "text": testo[:4000],
                                    "disable_web_page_preview": "true"}).encode()
    richiesta = urllib.request.Request(f"https://api.telegram.org/bot{token}/sendMessage", data=corpo,
                                       method="POST")
    try:
        with urllib.request.urlopen(richiesta, timeout=20) as risposta:  # tcv: ignore[B310] indirizzo https fisso
            esito = json.loads(risposta.read().decode("utf-8", errors="replace") or "{}")
    except urllib.error.HTTPError as exc:
        raise RuntimeError(nascondi(tr("Telegram ha risposto {codice}", codice=exc.code), token)) from None
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise RuntimeError(nascondi(tr("Telegram non raggiunto ({errore})", errore=exc.__class__.__name__), token)) from None
    if not esito.get("ok"):
        raise RuntimeError(nascondi(tr("Telegram ha rifiutato il messaggio: {motivo}",
                                      motivo=esito.get('description', '?')), token))


def file_notificati() -> Path:
    return progetti.cartella() / "notificati.json"


def gravi_di(snap: dict) -> dict[str, dict[str, list]]:
    return {pid: {fp: v for fp, v in (voce.get("problemi") or {}).items() if v[0] in GRAVI}
            for pid, voce in (snap.get("progetti") or {}).items()}


def testo_notifica(nuovi: dict[str, list[dict]], snap: dict) -> str:
    totale = sum(len(v) for v in nuovi.values())
    if inglese():
        righe = [f"THE CODE VERIFIER: {totale} new serious problem{'' if totale == 1 else 's'}"]
    else:
        righe = [f"THE CODE VERIFIER: {totale} problem{'a' if totale == 1 else 'i'} grav{'e' if totale == 1 else 'i'} "
                 f"nuov{'o' if totale == 1 else 'i'}"]
    for pid, lista in nuovi.items():
        voce = snap["progetti"][pid]
        righe += ["", tr("{nome} (sicurezza {sicurezza})", nome=voce['nome'], sicurezza=numero(voce))]
        righe += [f"- {riga_problema(x)}" for x in _ordina(lista)[:5]]
        if len(lista) > 5:
            righe.append(tr("... e altri {n} (nel cruscotto)", n=len(lista) - 5))
    return "\n".join(righe)


def _gravi_nuovi(attuali: dict[str, dict[str, list]], registro: dict | None) -> dict[str, list[dict]]:
    """I problemi gravi che non c'erano all'ultima notifica, per progetto (niente per i progetti appena seguiti)."""
    if registro is None:
        return {}
    gia = registro.get("progetti") or {}
    nuovi: dict[str, list[dict]] = {}
    for pid, problemi_ in attuali.items():
        lista = [_problema(fp, v) for fp, v in problemi_.items() if pid in gia and fp not in set(gia[pid])]
        if lista:
            nuovi[pid] = lista
    return nuovi


def notifica_gravi(snap: dict) -> dict:
    """Se la notifica e' configurata, manda su Telegram i problemi gravi comparsi dall'ultima notifica.
    La prima volta (e per un progetto appena aggiunto) registra quelli che ci sono senza mandare niente."""
    cfg = leggi_notifiche()
    if not configurata(cfg):
        return {"inviata": False, "nuovi": 0, "motivo": tr("notifiche non configurate")}
    attuali = gravi_di(snap)
    registro = _leggi_json(file_notificati())
    nuovi = _gravi_nuovi(attuali, registro)
    esito = {"inviata": False, "nuovi": sum(len(v) for v in nuovi.values()), "motivo": ""}
    if registro is None:
        esito["motivo"] = tr_n(N_("prima volta: registrato {n} problema grave gia' presente"),
                               N_("prima volta: registrati {n} problemi gravi gia' presenti"),
                             n=sum(len(v) for v in attuali.values()))
    elif nuovi:
        try:
            invia_telegram(cfg, testo_notifica(nuovi, snap))
            esito.update(inviata=True, motivo=tr_n(N_("inviato {n} problema grave nuovo"),
                                                   N_("inviati {n} problemi gravi nuovi"), n=esito['nuovi']))
        except RuntimeError as exc:
            return {**esito, "motivo": tr("non inviata: {exc}", exc=exc)}  # il registro resta: si riprova la volta dopo
    else:
        esito["motivo"] = tr("nessun problema grave nuovo")
    _scrivi_json(file_notificati(), {"schema": SCHEMA, "progetti": {pid: sorted(v) for pid, v in attuali.items()}})
    return esito


def file_avvisi_sla() -> Path:
    return progetti.cartella() / "sla_avvisati.json"


def in_uscita_dallo_sla(snap: dict, oggi: date) -> dict[str, list[dict]]:
    """Per progetto, i problemi di sicurezza la cui scadenza SLA e' domani (o oggi: se ieri il giro non c'e' stato,
    l'avviso arriva comunque prima che scada)."""
    entro = {oggi.isoformat(), (oggi + timedelta(days=1)).isoformat()}
    out: dict[str, list[dict]] = {}
    for pid, voce in (snap.get("progetti") or {}).items():
        if voce.get("avvisa_sla") is False:
            continue
        lista = [_problema(fp, v) for fp, v in (voce.get("problemi") or {}).items()
                 if len(v) > 8 and v[8] in entro]
        if lista:
            out[pid] = _ordina(lista)
    return out


def testo_avviso_sla(scadono: dict[str, list[dict]], snap: dict, oggi: date) -> str:
    totale = sum(len(v) for v in scadono.values())
    if inglese():
        righe = [f"THE CODE VERIFIER: {totale} security problem{'' if totale == 1 else 's'} "
                 f"{'goes' if totale == 1 else 'go'} past the SLA by tomorrow"]
    else:
        righe = [f"THE CODE VERIFIER: {totale} problem{'a' if totale == 1 else 'i'} di sicurezza "
                 f"{'esce' if totale == 1 else 'escono'} dallo SLA entro domani"]
    for pid, lista in scadono.items():
        righe += ["", str(snap["progetti"][pid]["nome"])]
        for x in lista[:5]:
            quando = tr("oggi") if x["scade_sla"] == oggi.isoformat() else tr("domani")
            righe.append(tr("- scade {quando}: {problema}", quando=quando, problema=riga_problema(x)))
        if len(lista) > 5:
            righe.append(tr("... e altri {n} (nel cruscotto)", n=len(lista) - 5))
    return "\n".join(righe)


def _da_avvisare_sla(snap: dict, oggi: date, registro: dict) -> dict[str, list[dict]]:
    """Per progetto, i problemi in uscita dallo SLA non ancora avvisati per la stessa scadenza."""
    scadono = {pid: [x for x in lista if registro.get(f"{pid}:{x['impronta']}") != x["scade_sla"]]
               for pid, lista in in_uscita_dallo_sla(snap, oggi).items()}
    return {pid: lista for pid, lista in scadono.items() if lista}


def avvisa_sla(snap: dict, quando: datetime | None = None) -> dict:
    """Se la notifica su Telegram e' configurata, avvisa il giorno prima dei problemi che escono dallo SLA. Ogni
    problema una volta sola per scadenza (registro `progetti/sla_avvisati.json`)."""
    cfg = leggi_notifiche()
    if not configurata(cfg):
        return {"inviato": False, "problemi": 0, "motivo": tr("notifiche non configurate")}
    oggi = giorno_locale(quando)
    registro = (_leggi_json(file_avvisi_sla()) or {}).get("avvisati") or {}
    registro = {k: v for k, v in registro.items() if str(v) >= oggi.isoformat()}  # le scadenze passate si scordano
    scadono = _da_avvisare_sla(snap, oggi, registro)
    n = sum(len(v) for v in scadono.values())
    if not n:
        esito = {"inviato": False, "problemi": 0, "motivo": tr("nessun problema esce dallo SLA entro domani")}
    else:
        try:
            invia_telegram(cfg, testo_avviso_sla(scadono, snap, oggi))
        except RuntimeError as exc:
            return {"inviato": False, "problemi": n, "motivo": tr("non inviato: {exc}", exc=exc)}
        for pid, lista in scadono.items():
            registro.update({f"{pid}:{x['impronta']}": x["scade_sla"] for x in lista})
        esito = {"inviato": True, "problemi": n, "motivo": tr_n(N_("avvisato {n} problema in uscita dallo SLA"),
                                                                N_("avvisati {n} problemi in uscita dallo SLA"), n=n)}
    _scrivi_json(file_avvisi_sla(), {"schema": SCHEMA, "avvisati": registro})
    return esito


# ---------------------------------------------------------------- documenti (Markdown e HTML dallo stesso testo)
class Documento:
    """Un documento semplice da scrivere sia in Markdown sia in HTML: titoli, paragrafi, elenchi."""

    def __init__(self, titolo: str):
        self.titolo = titolo
        self.blocchi: list[tuple[str, list[str]]] = []  # ("h2" | "p" | "ul", righe)

    def h2(self, t: str):
        self.blocchi.append(("h2", [t]))

    def p(self, t: str):
        self.blocchi.append(("p", [t]))

    def elenco(self, voci: list[str]):
        if voci:
            self.blocchi.append(("ul", list(voci)))

    def md(self) -> str:
        out = [f"# {self.titolo}", ""]
        for tipo, v in self.blocchi:
            out += ([f"## {v[0]}"] if tipo == "h2" else [v[0]] if tipo == "p" else [f"- {x}" for x in v]) + [""]
        return "\n".join(out).rstrip() + "\n"

    def html(self) -> str:
        corpo = []
        for tipo, v in self.blocchi:
            if tipo == "ul":
                corpo.append("<ul>" + "".join(f"<li>{escape(x)}</li>" for x in v) + "</ul>")
            else:
                corpo.append(f"<{tipo}>{escape(v[0])}</{tipo}>")
        return (f"<!DOCTYPE html>\n<html lang='{'en' if inglese() else 'it'}'><head><meta charset='utf-8'>"
                "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'\">"
                f"<title>{escape(self.titolo)}</title><style>body{{font:14px/1.5 system-ui,Segoe UI,sans-serif;"
                "max-width:900px;margin:24px auto;padding:0 16px;color:#191919}h1{font-size:20px}h2{font-size:16px;"
                "margin-top:24px}li{margin:3px 0}</style></head><body>"
                f"<h1>{escape(self.titolo)}</h1>{''.join(corpo)}</body></html>\n")


# ---------------------------------------------------------------- rapporto settimanale
def cartella_settimanali() -> Path:
    return progetti.cartella() / "settimanali"


def settimana(giorno: date) -> str:
    anno, sett, _ = giorno.isocalendar()
    return f"{anno}-W{sett:02d}"


def settimanale_dovuto(quando: datetime | None = None) -> bool:
    return not (cartella_settimanali() / f"{settimana(giorno_locale(quando))}.md").exists()


def _media(voci) -> int | None:
    vals = [v["sicurezza"] for v in voci if valore(v) is not None]
    return round(sum(vals) / len(vals)) if vals else None


def tempi_della_settimana(elenco: list[dict], oggi: date) -> dict[str, list[int]]:
    """Per gravita', i giorni che ci sono voluti a correggere i problemi di sicurezza spariti negli ultimi 7 giorni,
    da tutti i progetti (le `impronte` dei loro report)."""
    from tcv import eta
    da, a = (oggi - timedelta(days=6)).isoformat(), oggi.isoformat()
    out: dict[str, list[int]] = {}
    for p in elenco:
        data = _leggi_json(progetti.dati(p) / "tcv-report" / "report.json") or {}
        for sev, giorni in eta.tempi_di_correzione(data.get("impronte") or {}, da, a).items():
            out.setdefault(sev, []).extend(giorni)
    return out


def frase_tempi(tempi: dict[str, list[int]]) -> str:
    parti = []
    for sev in ("critical", "high", "medium", "low"):
        if tempi.get(sev):
            media = sum(tempi[sev]) / len(tempi[sev])
            if inglese():
                parti.append(f"{sev} {media:.0f} day{'' if round(media) == 1 else 's'} ({len(tempi[sev])})")
            else:
                parti.append(f"{sev} {media:.0f} giorn{'o' if round(media) == 1 else 'i'} ({len(tempi[sev])})")
    return ", ".join(parti)


def _righe_della_settimana(prima: dict | None, media: int | None, gravi: int, c: dict) -> list[str]:
    """Sicurezza media, problemi gravi e (col confronto) nuovi, risolti e tornati in settimana."""
    if c["senza_confronto"]:
        return [tr("sicurezza media {media}", media="-" if media is None else media), tr("problemi gravi attivi {n}", n=gravi)]
    nuovi = sum(len(x["nuovi"]) for x in c["progetti"])
    risolti = sum(len(x["risolti"]) for x in c["progetti"])
    tornati = sum(len(x.get("tornati") or []) for x in c["progetti"])
    return [tr("sicurezza media {media}", media=_freccia([_media(((prima or {}).get('progetti') or {}).values()), media])),
            tr("problemi gravi attivi {n}", n=gravi),
            tr("problemi di sicurezza nuovi in settimana: {nuovi}, risolti: {risolti}", nuovi=nuovi, risolti=risolti)
            + (tr(", tornati dopo essere stati corretti: {n}", n=tornati) if tornati else "")]


def _voti_a_meta(voci: list[dict]) -> list[str]:
    """I progetti che nella media non entrano, o ci entrano con un voto che non vale per tutto il codice."""
    a_meta = sorted(str(v.get("nome")) for v in voci if parziale(v))
    senza = sorted(str(v.get("nome")) for v in voci if non_valutabile(v))
    out = [tr("voto di sicurezza parziale: {elenco}", elenco=", ".join(a_meta))] if a_meta else []
    return out + ([tr("sicurezza non valutabile, fuori dalla media: {elenco}", elenco=", ".join(senza))] if senza else [])


def _quanti_fuori_sla(voci: dict) -> int:
    """I problemi delle voci di istantanea con la scadenza SLA gia' passata."""
    return sum(1 for v in voci.values() for x in (v.get("problemi") or {}).values()
               if len(x) > 8 and x[8] and str(x[8]) < giorno_locale().isoformat())


def _in_breve(doc: Documento, elenco: list[dict], prima: dict | None, dopo: dict, c: dict,
              tempi: dict[str, list[int]] | None = None) -> None:
    voci = dopo["progetti"]
    righe = [tr("{n} progetti verificati su {seguiti} seguiti", n=len(voci), seguiti=len(elenco))]
    media = _media(voci.values())
    gravi = sum(int(v.get("gravi") or 0) for v in voci.values())
    righe += _righe_della_settimana(prima, media, gravi, c)
    righe += _voti_a_meta(list(voci.values()))
    if tempi and frase_tempi(tempi):
        righe.append(tr("tempo medio di correzione (problemi di sicurezza spariti in settimana, tra parentesi quanti): ")
                     + frase_tempi(tempi))
    fuori = _quanti_fuori_sla(voci)
    if fuori:
        righe.append(tr("problemi di sicurezza fuori SLA: {n}", n=fuori))
    doc.h2(tr("In breve"))
    doc.elenco(righe)


def _famiglie_doc(doc: Documento, elenco: list[dict], righe: dict[str, dict]) -> None:
    fam = progetti.famiglie(elenco)
    gruppi: dict[str, list[dict]] = {}
    for p in elenco:
        nome = fam.get(p["id"])
        if nome:
            gruppi.setdefault(nome, []).append({"nome": p["nome"], **(righe.get(p["id"]) or {})})
    if not gruppi:
        return
    voci = []
    for nome, membri in sorted(gruppi.items()):
        i = progetti.insieme(membri)
        voci.append(tr("{nome}: sicurezza d'insieme {sicurezza} (peggiore {peggiore}, {peggiore_nome}), "
                       "{gravi} gravi, {progetti} progetti", nome=nome, sicurezza=numero(i),
                       peggiore=progetti.voto_peggiore(i), peggiore_nome=i['peggiore_nome'] or "-", gravi=i['gravi'],
                       progetti=i['progetti']))
    doc.h2(tr("Famiglie"))
    doc.elenco(voci)


def _progetto_doc(doc: Documento, x: dict, p: dict, quando: datetime) -> None:
    from tcv.history import load
    da = (quando - timedelta(days=7)).isoformat()
    verifiche = [e for e in load(progetti.dati(p)) if str(e.get("date", "")) >= da] if p else []
    doc.p(tr("{nome}: sicurezza {sicurezza}, difetti {difetti}", nome=x['nome'], sicurezza=freccia_voto(x),
             difetti=_freccia(x['difetti']))
          + (tr(", progetto nuovo in elenco") if x["nuovo_progetto"] else "")
          + tr("; {verifiche} verifiche in settimana; {nuovi} nuovi, {risolti} risolti", verifiche=len(verifiche),
               nuovi=len(x['nuovi']), risolti=len(x['risolti']))
          + (tr_n(N_(", {n} tornato."), N_(", {n} tornati."), n=len(x['tornati'])) if x.get("tornati") else "."))
    altri = [tr_n(N_("... e un altro nuovo"),
                  N_("... e altri {n} nuovi"), n=len(x['nuovi']) - 10)] if len(x["nuovi"]) > 10 else []
    doc.elenco([tr("tornato: {problema}", problema=riga_problema(y)) for y in (x.get("tornati") or [])[:10]]
               + [tr("nuovo: {problema}", problema=riga_problema(y)) for y in x["nuovi"][:10]] + altri
               + [tr("risolto: {problema}", problema=riga_problema(y, False)) for y in x["risolti"][:5]])


def _resto_doc(doc: Documento, elenco: list[dict], righe: dict[str, dict], voci: dict, c: dict) -> None:
    per_id = {p["id"]: p for p in elenco}
    con_novita = {x["id"] for x in c["progetti"]}
    fermi = sorted(per_id[pid]["nome"] for pid in voci if pid not in con_novita and pid in per_id)
    if fermi and not c["senza_confronto"]:
        doc.h2(tr("Senza novita'"))
        doc.p(", ".join(fermi))
    if c["tolti"]:
        doc.p(tr("Tolti dall'elenco in settimana: ") + ", ".join(str(t) for t in c["tolti"]))
    _non_riusciti(doc, elenco, righe, voci)


def _non_riusciti(doc: Documento, elenco: list[dict], righe: dict[str, dict], voci: dict) -> None:
    errori = [f"{p['nome']}: {righe[p['id']]['errore']}" for p in elenco if (righe.get(p["id"]) or {}).get("errore")]
    _sezione(doc, tr("Verifiche non riuscite"), errori, len(errori))
    mai = [p["nome"] for p in elenco if p["id"] not in voci]
    if mai:
        doc.p(tr("Mai verificati: ") + ", ".join(mai))


def rapporto_settimanale(elenco: list[dict], righe: dict[str, dict], quando: datetime | None = None) -> Documento:
    """Cosa e' cambiato in settimana in tutti i progetti: l'istantanea di adesso contro quella di 7 giorni fa."""
    quando = quando or adesso_utc()
    oggi = giorno_locale(quando)
    prima = di_una_settimana_fa(oggi)
    dopo = istantanea(elenco, righe, quando)
    c = cambi(prima, dopo)
    doc = Documento(tr("Rapporto settimanale di THE CODE VERIFIER, settimana {settimana}", settimana=settimana(oggi)))
    doc.p(tr("Scritto il {quando}. ", quando=quando.astimezone().strftime('%Y-%m-%d %H:%M'))
          + (tr("Confronto con lo stato del {giorno}.", giorno=prima['giorno']) if prima else
             tr("Nessuno stato salvato di giorni precedenti: questo rapporto fa da punto di partenza.")))
    _in_breve(doc, elenco, prima, dopo, c, tempi_della_settimana(elenco, oggi))
    _famiglie_doc(doc, elenco, righe)
    if c["progetti"] and not c["senza_confronto"]:
        doc.h2(tr("Progetto per progetto"))
        per_id = {p["id"]: p for p in elenco}
        for x in c["progetti"]:
            _progetto_doc(doc, x, per_id.get(x["id"], {}), quando)
    _resto_doc(doc, elenco, righe, dopo["progetti"], c)
    return doc


def scrivi_settimanale(elenco: list[dict], righe: dict[str, dict], quando: datetime | None = None) -> list[Path]:
    doc = rapporto_settimanale(elenco, righe, quando)
    nome = settimana(giorno_locale(quando))
    cartella = cartella_settimanali()
    return [_scrivi_testo(cartella / f"{nome}.md", doc.md()), _scrivi_testo(cartella / f"{nome}.html", doc.html())]


# ---------------------------------------------------------------- rapporti per le chat dei progetti
def cartella_rapporti() -> Path:
    return progetti.cartella() / "rapporti"


def _indice() -> dict:
    return (_leggi_json(cartella_rapporti() / "indice.json") or {}).get("progetti") or {}


def _sezione(doc: Documento, titolo: str, voci: list[str], massimo: int) -> None:
    """Un titolo e un elenco (al massimo `massimo` voci, poi «e altri N»); niente se l'elenco e' vuoto."""
    if voci:
        doc.h2(titolo)
        doc.elenco(voci[:massimo] + ([tr("... e altri {n}", n=len(voci) - massimo)] if len(voci) > massimo else []))


def rapporto_progetto(p: dict, r: dict, c: dict, da: str | None, quando: datetime) -> str:
    chat = p.get("chat") or p["nome"]
    doc = Documento(tr("Rapporto di THE CODE VERIFIER per «{chat}»", chat=chat))
    verificato = str(r.get("verificato") or "")[:16].replace("T", " ")
    doc.p(tr("Progetto {nome} ({sorgente}), verificato il {verificato} UTC", nome=p['nome'], sorgente=p['sorgente'],
             verificato=verificato)
          + (tr("; novita' dal {da} UTC.", da=str(da)[:16].replace('T', ' ')) if da else "."))
    doc.p(tr("Sicurezza {sicurezza}, probabili difetti {difetti}/100, {attivi} risultati attivi, {gravi} gravi.",
             sicurezza=freccia_voto(c, in_cento), difetti=_freccia(c['difetti']), attivi=r.get('attivi', 0),
             gravi=r.get('gravi', 0)))
    if avviso(r):
        doc.p(avviso(r))
    _sezione(doc, tr("Problemi tornati ({n})", n=len(c.get('tornati') or [])),
             [riga_problema(x) for x in c.get("tornati") or []], 20)
    _sezione(doc, tr("Problemi di sicurezza nuovi ({n})", n=len(c['nuovi'])), [riga_problema(x) for x in c["nuovi"]], 20)
    _sezione(doc, tr("Risolti ({n})", n=len(c['risolti'])), [riga_problema(x, False) for x in c["risolti"]], 10)
    _sezione(doc, tr("Da guardare per primi"),
             [f"{x['gravita']} {x['file'] or '-'}{':' + str(x['riga']) if x.get('riga') else ''} "
              f"{x['messaggio']} ({x['strumento']} {x['regola']})" for x in r.get("primi") or []], 10)
    _sezione(doc, tr("Per sistemare"), progetti.per_progetto(p, r).get("comandi") or [], 20)
    doc.p(tr("Preparato il {quando}: da inoltrare cosi' com'e' nella chat del progetto. Un problema spiegato con il "
             "suo codice: tcv spiega <id> nella cartella del progetto.",
             quando=quando.astimezone().strftime('%Y-%m-%d %H:%M')))
    return doc.md()


def prepara_rapporti(elenco: list[dict], righe: dict[str, dict], quando: datetime | None = None) -> list[dict]:
    """Un rapporto per ogni progetto con novita' dall'ultimo rapporto (o, la prima volta, da ieri). La prima volta
    senza un punto di partenza registra lo stato e non scrive niente."""
    quando = quando or adesso_utc()
    indice = _indice()
    snap = istantanea(elenco, righe, quando)
    ieri = precedente(giorno_locale(quando))
    scritti = []
    for p in elenco:
        voce = snap["progetti"].get(p["id"])
        if voce is None:
            continue
        prima = indice.get(p["id"]) or ((ieri or {}).get("progetti") or {}).get(p["id"])
        base = {"data": snap["data"], **{k: voce[k] for k in ("sicurezza", "security_state", "difetti", "gravi",
                                                                    "problemi")}}
        if prima is None:
            indice[p["id"]] = {**base, "file": None}
            continue
        c = cambi_progetto(prima, voce)
        if not ha_novita(c):
            indice[p["id"]] = {"file": None, **prima}
            continue
        path = cartella_rapporti() / f"{nome_file(p['nome'], p['id'])}.md"
        _scrivi_testo(path, rapporto_progetto(p, righe.get(p["id"]) or {}, c, prima.get("data"), quando))
        indice[p["id"]] = {**base, "file": path.name, "scritto": quando.isoformat(timespec="seconds"),
                           "nuovi": len(c["nuovi"]), "risolti": len(c["risolti"]), "tornati": len(c["tornati"])}
        scritti.append({"id": p["id"], "nome": p["nome"], "file": str(path), "nuovi": len(c["nuovi"]),
                        "risolti": len(c["risolti"]), "tornati": len(c["tornati"])})
    _scrivi_json(cartella_rapporti() / "indice.json", {"schema": SCHEMA, "progetti": indice})
    return scritti


def elenco_rapporti(elenco: list[dict]) -> list[dict]:
    """I rapporti pronti da inoltrare, dal piu' recente."""
    indice = _indice()
    out = []
    for p in elenco:
        voce = indice.get(p["id"]) or {}
        if not voce.get("file") or not (cartella_rapporti() / voce["file"]).is_file():
            continue
        out.append({"id": p["id"], "nome": p["nome"], "chat": p.get("chat") or p["nome"],
                    "scritto": voce.get("scritto"), "nuovi": voce.get("nuovi"), "risolti": voce.get("risolti"),
                    "file": str(cartella_rapporti() / voce["file"])})
    return sorted(out, key=lambda x: str(x["scritto"] or ""), reverse=True)


# ---------------------------------------------------------------- il giro di ogni notte
def file_giro() -> Path:
    return progetti.cartella() / "giro.json"


def stato_giro() -> dict | None:
    return _leggi_json(file_giro())


def _ore_da(iso: str | None, quando: datetime) -> float:
    try:
        return (quando - datetime.fromisoformat(str(iso))).total_seconds() / 3600
    except (TypeError, ValueError):
        return 1e9


def _ripresa(s: dict, ids: list[str]) -> dict:
    """Il piano che riprende un giro rimasto a meta': i progetti gia' fatti non si rifanno."""
    fatti = [i for i in s.get("fatti") or [] if i in ids]
    return {"iniziato": s["iniziato"], "ripresa": True, "gia_fatto": None, "tutto": bool(s.get("tutto")),
            "fatti": fatti, "da_fare": [i for i in ids if i not in fatti], "esiti": s.get("esiti") or {}}


def piano_giro(elenco: list[dict], tutto: bool = False, quando: datetime | None = None) -> dict:
    """Cosa fara' il giro: riprende quello rimasto a meta' (da meno di ORE_RIPRESA ore), non rifa' quello finito
    da poco (meno di 20 ore; tutto=True lo rifa'), altrimenti ne comincia uno nuovo."""
    quando = quando or adesso_utc()
    ids = [p["id"] for p in elenco]
    s = stato_giro() or {}
    if s and not s.get("finito") and _ore_da(s.get("iniziato"), quando) < ORE_RIPRESA:
        return _ripresa(s, ids)
    if not tutto and _ore_da(s.get("finito"), quando) < progetti.ORE_DI_VALIDITA:
        return {"iniziato": s.get("iniziato"), "ripresa": False, "gia_fatto": s["finito"], "tutto": False,
                "fatti": ids, "da_fare": [], "esiti": s.get("esiti") or {}}
    return {"iniziato": quando.isoformat(timespec="seconds"), "ripresa": False, "gia_fatto": None, "tutto": tutto,
            "fatti": [], "da_fare": ids, "esiti": {}}


def esegui_giro(elenco: list[dict], piano: dict, stampa=lambda s: None) -> dict:
    """Verifica i progetti del piano uno alla volta. Report e storico di ognuno si scrivono appena e' finito, e lo
    stato del giro dopo ogni progetto: un'interruzione perde al massimo il progetto a cui si stava lavorando."""
    per_id = {p["id"]: p for p in elenco}
    stato = {"schema": SCHEMA, "iniziato": piano["iniziato"], "tutto": piano["tutto"], "fatti": list(piano["fatti"]),
             "esiti": dict(piano.get("esiti") or {}), "finito": None}
    da_fare = [pid for pid in piano["da_fare"] if pid in per_id]
    _scrivi_json(file_giro(), stato)
    for k, pid in enumerate(da_fare, 1):
        pr = per_id[pid]
        stampa(f"[{k}/{len(da_fare)}] {pr['nome']}...")
        result, errore, motivo = progetti.analizza(pr, piano["tutto"])
        if result is not None:
            progetti.scrivi_risultato(pr, result)
            esito = {"nome": pr["nome"], "esito": "verificato", "sicurezza": result.scores.security,
                     "security_state": result.scores.security_state, "difetti": result.scores.quality,
                     "nuovi": result.baseline.new if result.baseline else None}
            stampa(tr("      sicurezza {sicurezza}, difetti {difetti}", sicurezza=numero(result.scores),
                      difetti=result.scores.quality)
                   + (tr_n(N_(", {n} nuovo"), N_(", {n} nuovi"), n=result.baseline.new) if result.baseline else ""))
        elif errore:
            esito = {"nome": pr["nome"], "esito": "errore", "errore": errore}
            stampa(tr("      non riuscita: {errore}", errore=errore))
        else:
            esito = {"nome": pr["nome"], "esito": "invariato", "motivo": motivo}
            stampa(f"      {motivo}")
        stato["esiti"][pid] = esito
        stato["fatti"].append(pid)
        _scrivi_json(file_giro(), stato)
    stato["finito"] = adesso_utc().isoformat(timespec="seconds")
    _scrivi_json(file_giro(), stato)
    return stato


def righe_cruscotto(elenco: list[dict], errori: dict[str, str] | None = None) -> dict[str, dict]:
    errori = errori or {}
    return {p["id"]: {**progetti.riassunto(progetti.dati(p), Path(p["percorso"])),
                      **({"errore": errori[p["id"]]} if p["id"] in errori else {})} for p in elenco}


def dopo_verifica(elenco: list[dict], errori: dict[str, str] | None = None, settimanale: bool = True,
                  quando: datetime | None = None) -> dict:
    """Dopo una verifica: istantanea del giorno, cruscotto, rapporti per le chat, notifica dei problemi gravi
    nuovi e, se e' cominciata una settimana nuova, il rapporto settimanale."""
    quando = quando or adesso_utc()
    righe = righe_cruscotto(elenco, errori)
    snap = istantanea(elenco, righe, quando)
    out: dict = {"istantanea": str(salva_istantanea(snap))}
    out["cruscotto"] = str(progetti.scrivi_cruscotto(elenco, righe))
    from tcv.esporta import scrivi_riepilogo  # riepilogo.txt e riepilogo.pdf accanto al cruscotto
    out["riepilogo"] = {k: str(v) for k, v in scrivi_riepilogo(elenco, errori).items()}
    out["rapporti"] = prepara_rapporti(elenco, righe, quando)
    out["notifica"] = notifica_gravi(snap)
    out["avviso_sla"] = avvisa_sla(snap, quando)
    dovuto = settimanale and settimanale_dovuto(quando) and di_una_settimana_fa(giorno_locale(quando)) is not None
    out["settimanale"] = [str(x) for x in scrivi_settimanale(elenco, righe, quando)] if dovuto else []
    return out


# ---------------------------------------------------------------- Utilita' di pianificazione di Windows
def file_script_notte() -> Path:
    return progetti.cartella() / "notte.pyw"


def file_attivita() -> Path:
    return progetti.cartella() / "attivita-notturna.xml"


def interprete_senza_finestra() -> str:
    """pythonw accanto al Python in uso (niente finestra nera di notte), altrimenti lo stesso Python."""
    p = Path(sys.executable)
    w = p.with_name("pythonw.exe") if p.name.lower() == "python.exe" else p
    return str(w if w.is_file() else p)


def vera(cartella: Path) -> Path:
    """Dove sta davvero una cartella. Dentro un'app impacchettata (come l'app di Claude su Windows) AppData e' una
    copia privata: l'attivita' pianificata, che gira fuori, deve puntare li', non all'AppData di tutti."""
    try:
        return cartella.resolve() if cartella.exists() else cartella
    except OSError:
        return cartella


def cartelle_tcv() -> dict[str, str]:
    """Le cartelle di TCV da passare all'attivita': quelle impostate e quelle che stanno altrove davvero."""
    from tcv import luoghi
    out = {}
    for nome, cartella in (("TCV_HOME", luoghi.base()), ("TCV_PROGETTI_DIR", luoghi.progetti()),
                           ("TCV_TOOLS_DIR", luoghi.strumenti()), ("TCV_CACHE_DIR", luoghi.cache())):
        dove = vera(cartella)
        if os.environ.get(nome) or os.path.normcase(str(dove)) != os.path.normcase(str(cartella)):
            out[nome] = str(dove)
    return out


def script_notte() -> str:
    """Lo script che l'attivita' lancia: le stesse cartelle di TCV di chi l'ha creata, l'uscita in notte.log."""
    import tcv
    variabili = cartelle_tcv()
    sorgenti = str(Path(tcv.__file__).resolve().parent.parent)
    registro = vera(progetti.cartella()) / "notte.log"
    return (f"# Scritto da THE CODE VERIFIER: lo lancia l'attivita' «{NOME_ATTIVITA}» dell'Utilita' di\n"
            "# pianificazione di Windows. Si rigenera con: tcv progetti pianifica\n"
            "import os\nimport sys\n\n"
            f"os.environ.update({json.dumps(variabili, ensure_ascii=False)})\n"
            f"sys.path.insert(0, {json.dumps(sorgenti, ensure_ascii=False)})\n"
            f"REGISTRO = {json.dumps(str(registro), ensure_ascii=False)}\n"
            "try:\n"
            "    if os.path.getsize(REGISTRO) > 1_000_000:\n"
            "        os.replace(REGISTRO, REGISTRO + '.1')\n"
            "except OSError:\n"
            "    pass\n"
            "sys.stdout = sys.stderr = open(REGISTRO, 'a', encoding='utf-8', buffering=1)\n"
            "from tcv.cli import main\n\n"
            "sys.exit(main(['progetti', 'notte']))\n")


def xml_attivita(ora: str, interprete: str, script: Path, cartella: Path, utente: str | None = None,
                 quando: datetime | None = None) -> str:
    """La definizione dell'attivita': ogni giorno all'ora data e all'accesso (dopo 10 minuti), appena possibile se
    il computer era spento, senza permessi di amministratore, al massimo 8 ore."""
    quando = quando or adesso_utc()
    inizio = f"{giorno_locale(quando).isoformat()}T{ora}:00"
    utente_xml = f"<UserId>{escape(utente)}</UserId>" if utente else ""
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>THE CODE VERIFIER: verifica di tutti i progetti seguiti, cruscotto, rapporti e notifiche. Se il giro si interrompe, riparte da dove era.</Description>
  </RegistrationInfo>
  <Triggers>
    <CalendarTrigger>
      <StartBoundary>{inizio}</StartBoundary>
      <Enabled>true</Enabled>
      <ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay>
    </CalendarTrigger>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <Delay>PT10M</Delay>
      {utente_xml}
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT8H</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{escape(interprete)}</Command>
      <Arguments>"{escape(str(script))}"</Arguments>
      <WorkingDirectory>{escape(str(cartella))}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"""


def comando_crea(xml: Path) -> list[str]:
    return ["schtasks", "/Create", "/TN", NOME_ATTIVITA, "/XML", str(xml), "/F"]


def comando_togli() -> list[str]:
    return ["schtasks", "/Delete", "/TN", NOME_ATTIVITA, "/F"]


def testo_comando(args: list[str]) -> str:
    return " ".join(f'"{a}"' if " " in a else a for a in args)


_SCHTASKS: Callable[[list[str]], tuple[int, str]] | None = None  # i collaudi: un esecutore finto


def esegui_schtasks(args: list[str]) -> tuple[int, str]:
    if _SCHTASKS is not None:
        return _SCHTASKS(args)
    if os.environ.get("PYTEST_CURRENT_TEST"):
        raise RuntimeError("collaudo: schtasks vero vietato")
    from tcv.runner import run
    res = run(args, timeout=60)
    return res.returncode, (res.stdout + res.stderr).strip()


def ora_valida(ora: str) -> bool:
    m = re.fullmatch(r"(\d{1,2}):(\d{2})", ora.strip())
    return m is not None and int(m.group(1)) < 24 and int(m.group(2)) < 60


def normalizza_ora(ora: str) -> str:
    h, m = ora.strip().split(":")
    return f"{int(h):02d}:{int(m):02d}"
