"""Controllo di un pacchetto prima di installarlo: `tcv exec dipendenze.controlla pacchetto=npm:nome@versione`.

Quattro domande, a servizi pubblici, mandando solo il nome del pacchetto e la versione:
- OSV (https://osv.dev): vulnerabilita' note e pacchetti malevoli (id MAL-);
- deps.dev: quando e' uscita la versione (le versioni di pochi giorni sono quelle a rischio), se e' deprecata, lo
  stato del progetto su PyPI (quarantena), il punteggio OpenSSF Scorecard del repository, i nomi simili a pacchetti
  molto piu' usati (pacchetti finti con un nome a un errore di battitura).

La risposta finisce con un verdetto: "no" (malevolo, in quarantena), "attenzione" (vulnerabilita', versione
appena uscita, deprecata, poco mantenuta, nome simile) o "ok". Le risposte di deps.dev restano nella cache di TCV.
"""

from __future__ import annotations

import json
import re
import urllib.request
from datetime import UTC, datetime

from tcv import __version__
from tcv.lingua import inglese, tr


URL_OSV = "https://api.osv.dev/v1/query"
# nome usato da TCV -> nome dell'ecosistema per OSV
ECOSISTEMI = {"npm": "npm", "pypi": "PyPI", "cargo": "crates.io", "golang": "Go", "nuget": "NuGet",
              "maven": "Maven"}
SINONIMI = {"pip": "pypi", "python": "pypi", "py": "pypi", "crates": "cargo", "crates.io": "cargo", "rust": "cargo",
            "go": "golang", "node": "npm", "js": "npm"}
GIORNI_RECENTE = 7
SCORECARD_BASSO = 3
VOLTE_PIU_USATO = 100


class PacchettoNonValido(ValueError):
    pass


def leggi(spec: str) -> tuple[str, str, str | None]:
    """"npm:@scope/nome@1.2.3" -> ("npm", "@scope/nome", "1.2.3"); la versione si puo' omettere."""
    if ":" not in spec:
        raise PacchettoNonValido(tr("manca l'ecosistema: scrivere ecosistema:nome@versione, es. npm:lodash@4.17.21"))
    eco, resto = spec.split(":", 1)
    eco = SINONIMI.get(eco.strip().lower(), eco.strip().lower())
    if eco not in ECOSISTEMI:
        raise PacchettoNonValido(tr("ecosistema {eco!r} sconosciuto (accettati: {accettati})", eco=eco,
                                    accettati=", ".join(ECOSISTEMI)))
    resto = resto.strip()
    if "@" in resto[1:]:
        i = resto.rindex("@")
        nome, versione = resto[:i], resto[i + 1:] or None
    else:
        nome, versione = resto, None
    if not nome or not re.fullmatch(r"[@\w.\-/:~]+", nome) or (versione and not re.fullmatch(r"[\w.\-+~^]+", versione)):
        raise PacchettoNonValido(tr("nome o versione non validi in {spec!r}", spec=spec))
    return eco, nome, versione


def _osv(eco: str, nome: str, versione: str) -> list[dict]:
    """Le vulnerabilita' che OSV conosce per quella versione (sostituita nei collaudi)."""
    corpo = json.dumps({"package": {"name": nome, "ecosystem": ECOSISTEMI[eco]}, "version": versione}).encode()
    req = urllib.request.Request(URL_OSV, data=corpo, method="POST", headers={
        "Content-Type": "application/json", "User-Agent": f"the-code-verifier/{__version__}"})
    with urllib.request.urlopen(req, timeout=30) as resp:  # tcv: ignore[B310] indirizzo https fisso
        return list(json.loads(resp.read(20_000_000)).get("vulns") or [])


def _ultima_versione(eco: str, nome: str) -> str | None:
    """La versione che il registro installa senza indicarne una (deps.dev: isDefault)."""
    import urllib.parse

    from tcv import depsdev
    try:
        dati = depsdev._get(f"systems/{depsdev.SISTEMI[eco]}/packages/{urllib.parse.quote(nome, safe='')}")
    except (OSError, ValueError):
        return None
    for v in dati.get("versions") or []:
        if v.get("isDefault"):
            return str((v.get("versionKey") or {}).get("version") or "") or None
    return None


def _giorni(quando: str | None) -> int | None:
    try:
        t = datetime.fromisoformat(str(quando or "").replace("Z", "+00:00"))
    except ValueError:
        return None
    return (datetime.now(UTC) - (t if t.tzinfo else t.replace(tzinfo=UTC))).days


def controlla(spec: str) -> dict:
    """Il resoconto del controllo; solleva PacchettoNonValido per una richiesta scritta male."""
    from tcv import depsdev
    eco, nome, versione = leggi(spec)
    note: list[str] = []
    versione = _versione_da_controllare(eco, nome, versione, note)
    motivi_no: list[str] = []
    motivi: list[str] = []
    avvisi, osv = _avvisi_osv(eco, nome, versione, note)
    _motivi_osv(avvisi, motivi_no, motivi)
    info = depsdev.informazioni([(eco, nome, versione)]).get(depsdev.chiave(eco, nome, versione)) or {}
    eta = _motivi_versione(info, motivi_no, motivi)
    scorecard = _scorecard(info, motivi)
    famosi = _nomi_famosi(eco, nome, motivi)
    verdetto = "no" if motivi_no else "attenzione" if motivi else "ok"
    return {"pacchetto": nome, "ecosistema": eco, "versione": versione, "verdetto": verdetto,
            "motivi": motivi_no + motivi, "avvisi": avvisi, "osv": osv, "eta_giorni": eta,
            "pubblicata": info.get("published"), "deprecata": bool(info.get("deprecated")),
            "stato": info.get("status"), "repository": info.get("project"),
            "scorecard": scorecard.get("punteggio"), "mantenuto": scorecard.get("mantenuto"),
            "simili": [n for n, _ in famosi], "note": note}


def _versione_da_controllare(eco: str, nome: str, versione: str | None, note: list[str]) -> str:
    """La versione indicata, o quella che si installa oggi (con una nota)."""
    if versione is not None:
        return versione
    versione = _ultima_versione(eco, nome)
    if versione is None:
        raise PacchettoNonValido(tr("{nome}: versione non indicata e deps.dev non conosce il pacchetto in {eco}: "
                                    "scrivere la versione (nome@1.2.3) o controllare il nome", nome=nome, eco=eco))
    note.append(tr("versione non indicata: controllata {versione}, quella che si installa oggi", versione=versione))
    return versione


def _avvisi_osv(eco: str, nome: str, versione: str, note: list[str]) -> tuple[list[dict], bool]:
    """Gli avvisi di OSV per la versione, e se OSV ha risposto."""
    from tcv.tools.extra import _osv_malevolo
    avvisi: list[dict] = []
    try:
        for v in _osv(eco, nome, versione):
            vid = str(v.get("id") or "")
            malevolo = _osv_malevolo([vid], [v])  # id MAL- o CWE-506, come nei risultati di osv-scanner
            avvisi.append({"id": vid, "alias": list(v.get("aliases") or []), "malevolo": malevolo,
                           "riassunto": str(v.get("summary") or v.get("details") or "")[:200]})
    except (OSError, ValueError):
        note.append(tr("OSV non raggiunto: vulnerabilita' e pacchetti malevoli non controllati"))
        return avvisi, False
    return avvisi, True


def _motivi_osv(avvisi: list[dict], motivi_no: list[str], motivi: list[str]) -> None:
    malevoli = [a["id"] for a in avvisi if a["malevolo"]]
    if malevoli:
        motivi_no.append(tr("pacchetto malevolo secondo OSV ({id}): non installarlo", id=", ".join(malevoli)))
    vulnerabilita = [a for a in avvisi if not a["malevolo"]]
    if vulnerabilita:
        elenco = ", ".join(a["id"] for a in vulnerabilita[:5]) + (" ..." if len(vulnerabilita) > 5 else "")
        if inglese():
            motivi.append(f"{len(vulnerabilita)} known vulnerabilit{'y' if len(vulnerabilita) == 1 else 'ies'} in "
                          f"this version ({elenco})")
        else:
            motivi.append(f"{len(vulnerabilita)} vulnerabilita' not{'a' if len(vulnerabilita) == 1 else 'e'} in questa "
                          f"versione ({elenco})")


def _motivi_versione(info: dict, motivi_no: list[str], motivi: list[str]) -> int | None:
    """Cosa dice deps.dev della versione (sconosciuta, appena uscita, in quarantena, deprecata); restituisce
    l'eta' in giorni."""
    if not info:
        motivi.append(tr("deps.dev non conosce questa versione: controllare nome e versione (un pacchetto che nessun "
                         "indice conosce puo' essere un errore di battitura), oppure deps.dev non e' raggiungibile"))
    eta = _giorni(info.get("published"))
    if eta is not None and eta < GIORNI_RECENTE:
        uscita = (tr("versione uscita meno di un giorno fa") if eta <= 0 else tr("versione uscita 1 giorno fa")
                  if eta == 1 else tr("versione uscita {eta} giorni fa", eta=eta))
        motivi.append(tr("{uscita}: i pacchetti compromessi di solito vengono scoperti nei primi giorni, meglio aspettare "
                         "almeno {giorni} giorni o usare la versione precedente", uscita=uscita, giorni=GIORNI_RECENTE))
    if info.get("status") == "quarantined":
        motivi_no.append(tr("PyPI ha messo il progetto in quarantena (sospetto malware)"))
    elif info.get("status") in ("archived", "deprecated") or info.get("deprecated"):
        motivi.append(tr("deprecato o archiviato dagli autori: non riceve piu' correzioni"))
    return eta


def _scorecard(info: dict, motivi: list[str]) -> dict:
    """Il punteggio OpenSSF Scorecard del repository, se deps.dev lo collega alla versione."""
    from tcv import depsdev
    if not info.get("project"):
        return {}
    scorecard = depsdev.progetti([info["project"]]).get(info["project"]) or {}
    punteggio, mantenuto = scorecard.get("punteggio"), scorecard.get("mantenuto")
    if (isinstance(punteggio, (int, float)) and punteggio < SCORECARD_BASSO) or mantenuto == 0:
        motivi.append(tr("repository {repo} poco mantenuto (OpenSSF Scorecard {punteggio}/10", repo=info["project"],
                         punteggio=punteggio)
                      + (tr(", nessuna attivita' negli ultimi 90 giorni") if mantenuto == 0 else "") + ")")
    return scorecard


def _nomi_famosi(eco: str, nome: str, motivi: list[str]) -> list[tuple[str, int]]:
    """I pacchetti con un nome simile e molto piu' scaricati (possibile errore di battitura)."""
    from tcv import depsdev
    simili = depsdev.simili(eco, nome)
    mio = simili.get("scaricamenti") or 0
    famosi = [(n, x) for n, x in simili.get("simili") or [] if x and x >= VOLTE_PIU_USATO * max(mio, 1)]
    if famosi:
        n, x = max(famosi, key=lambda v: v[1])
        motivi.append(tr("nome simile a '{nome}', scaricato {volte} volte di piu': controllare che sia il "
                         "pacchetto voluto e non un errore di battitura", nome=n, volte=x // max(mio, 1)))
    return famosi


def testo(r: dict) -> str:
    """Il resoconto in poche righe, per chi legge."""
    parole = {"no": tr("NON installare"), "attenzione": tr("da valutare"), "ok": tr("nessun problema trovato")}
    righe = [f"{r['ecosistema']}:{r['pacchetto']}@{r['versione']}: {parole[r['verdetto']]}"]
    righe += [f"- {m}" for m in r["motivi"]]
    eta = r["eta_giorni"]
    uscita = ("" if eta is None else tr("uscita meno di un giorno fa") if eta <= 0 else tr("uscita 1 giorno fa")
              if eta == 1 else tr("uscita {giorni} giorni fa", giorni=eta))
    dati = [x for x in (uscita,
                        f"Scorecard {r['scorecard']}/10" if r["scorecard"] is not None else "",
                        f"repository {r['repository']}" if r["repository"] else "") if x]
    if dati:
        righe.append("(" + ", ".join(dati) + ")")
    righe += [tr("nota: {nota}", nota=n) for n in r["note"]]
    return "\n".join(righe)
