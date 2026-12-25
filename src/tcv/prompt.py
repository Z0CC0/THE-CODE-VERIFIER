"""Prompt pronti per Claude Code: un'attivita' (correggere i problemi gravi, rivedere, spiegare, aggiornare le
dipendenze...) su un progetto, con i dati di THE CODE VERIFIER e i comandi esatti da usare.

Ogni prompt ha: dove sta il progetto e dove sono i report, come si lancia tcv e i comandi di quell'attivita', i
risultati di cui parla (pochi e compatti, mai il report intero: quanti altri ce ne sono e come vederli), le regole
(niente codice che non c'entra, collaudi, commit solo se chiesti) e cosa vuol dire «fatto». Dei segreti si danno
solo file, riga e regola. Il testo e' nella lingua in uso (tcv.lingua). Non scrive file.
"""

from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

from tcv.lingua import N_, inglese, messaggio_di, percorso_di, tr

GRAVITA = ("critical", "high", "medium", "low", "info")
RANGO = {g: 4 - i for i, g in enumerate(GRAVITA)}
MAX_PREDEFINITO = 10
MAX_TETTO = 50
MAX_MESSAGGIO = 300


@dataclass(frozen=True)
class Attivita:
    id: str
    titolo: str
    descrizione: str
    risultati: str = "none"          # none, optional, required: se usa il parametro findings
    gravita: str | None = None       # gravita' minima predefinita (parametro severity), None = non lo usa
    massimo: int | None = MAX_PREDEFINITO  # None = non usa max_findings
    domanda: bool = False            # vuole il parametro question


ATTIVITA: tuple[Attivita, ...] = (
    Attivita("fix", N_("Correggi i problemi gravi"),
             N_("I problemi confermati o piu' gravi, con file, riga e percorso dei dati: correggerli nel codice e "
                "riverificare"), risultati="optional", gravita="high"),
    Attivita("fix_one", N_("Correggi un risultato"),
             N_("Un risultato scelto (findings=<id>): correggerlo con una modifica piccola e riverificare"),
             risultati="required", massimo=None),
    Attivita("review", N_("Rivedi i risultati da rivedere"),
             N_("I risultati senza verdetto, dal piu' urgente: giudicarli e salvare i verdetti con "
                "verdetti.aggiungi"), risultati="optional", gravita="medium"),
    Attivita("explain", N_("Spiega un risultato a parole semplici"),
             N_("Un risultato (findings=<id>) spiegato a chi non programma: cosa, dove, perche' conta, come si "
                "corregge"), risultati="required", massimo=None),
    Attivita("deps", N_("Aggiorna le dipendenze vulnerabili"),
             N_("Le librerie con vulnerabilita' note, una per pacchetto con la versione che chiude gli avvisi: "
                "aggiornarle senza rompere il progetto")),
    Attivita("simplify", N_("Riduci la complessita'"),
             N_("Le funzioni piu' complesse: dividerle senza cambiare cio' che fanno, con i collaudi verdi prima e "
                "dopo"), risultati="optional", massimo=5),
    Attivita("release", N_("Controllo prima di un rilascio"),
             N_("Verifica completa, soglia del gate, cosa blocca il rilascio: alla fine un si' o un no con i "
                "motivi"), gravita="gate"),
    Attivita("ci_setup", N_("Metti TCV nella CI e nell'hook Git"),
             N_("Il workflow di GitHub Actions, Dependabot e l'hook che blocca i commit con problemi nuovi"),
             massimo=None),
    Attivita("handover", N_("Rapporto per un'altra chat o un collega"),
             N_("Lo stato del progetto e i problemi principali in un messaggio da inoltrare")),
    Attivita("question", N_("Una domanda sui risultati"),
             N_("Una domanda libera (question=...): Claude cerca la risposta nei dati di TCV e cita file, riga e "
                "id"), risultati="optional", massimo=None, domanda=True),
)
PER_ID = {a.id: a for a in ATTIVITA}
IDS = [a.id for a in ATTIVITA]


class ErrorePrompt(ValueError):
    """Un valore che il prompt non puo' usare: il parametro, il valore dato (None = niente) e la coda del messaggio
    (`accepted: ...` per E4, `matches <n>: ...; use the id` per un id ambiguo, E6)."""

    def __init__(self, parametro: str, dato, accettato: str, ambiguo: bool = False):
        super().__init__(accettato)
        self.parametro, self.dato = parametro, dato
        self.coda = accettato if ambiguo else f"accepted: {accettato}"


# ------------------------------------------------------------------ l'elenco delle attivita'
def parametri_di(a: Attivita) -> list[dict]:
    """I parametri di prompt.build che contano per un'attivita', con tipo, valori, predefinito e aiuto."""
    out = [{"name": "project", "type": "progetto", "values": None, "default": None, "required": False,
            "help": tr("un progetto di progetti.list (predefinito: la cartella di --data)")}]
    if a.risultati != "none":
        aiuto = (tr("l'id del risultato (da risultati.list, intero o almeno 4 caratteri)") if a.risultati == "required"
                 else tr("solo questi risultati: id separati da virgola (da risultati.list)"))
        out.append({"name": "findings", "type": "string", "values": None, "default": None,
                    "required": a.risultati == "required", "help": aiuto})
    if a.massimo is not None:
        out.append({"name": "max_findings", "type": "integer", "values": None, "default": a.massimo,
                    "required": False, "help": tr("quanti risultati mettere al massimo (da 1 a {tetto})",
                                                  tetto=MAX_TETTO)})
    if a.gravita:
        predefinita = a.gravita if a.gravita != "gate" else None
        aiuto = (tr("gravita' minima (predefinita: la soglia [gate] fail_on del progetto, altrimenti high)")
                 if a.gravita == "gate" else tr("gravita' minima"))
        out.append({"name": "severity", "type": "string", "values": list(GRAVITA), "default": predefinita,
                    "required": False, "help": aiuto})
    if a.domanda:
        out.append({"name": "question", "type": "string", "values": None, "default": None, "required": True,
                    "help": tr("la domanda, nella lingua che vuoi")})
    return out


def elenco_attivita() -> list[dict]:
    """Le attivita' per prompt.list, nella lingua in uso."""
    return [{"id": a.id, "title": tr(a.titolo), "description": tr(a.descrizione),
             "findings": a.risultati, "params": parametri_di(a)} for a in ATTIVITA]


# ------------------------------------------------------------------ da dove vengono i dati
@dataclass
class Fonte:
    nome: str
    codice: Path                      # la cartella con il codice (dove si cambiano i file)
    dati: Path                        # dove stanno tcv-report/, verdetti e storico (--data dei risultati)
    report: dict | None
    verdetti: dict[str, dict] = field(default_factory=dict)   # impronta -> verdetto in vigore adesso
    progetto: dict | None = None
    github: str | None = None         # proprietario/nome per i progetti presi da GitHub

    @property
    def findings(self) -> list[dict]:
        return [f for f in (self.report or {}).get("findings", []) if isinstance(f, dict)]

    def verdetto(self, f: dict) -> dict:
        return self.verdetti.get(str(f.get("fingerprint"))) or f.get("review") or {}

    def attivi(self) -> list[dict]:
        """I risultati attivi senza un verdetto «falso positivo» dato dopo la scansione."""
        return [f for f in self.findings if f.get("status") == "active"
                and self.verdetto(f).get("verdict") != "false_positive"]


def _leggi_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None


def _verdetti_di(cartella: Path) -> dict[str, dict]:
    dati = _leggi_json(Path(cartella) / ".tcv-reviews.json")
    out: dict[str, dict] = {}
    for r in (dati or {}).get("reviews", []) if isinstance(dati, dict) else []:
        if isinstance(r, dict) and r.get("fingerprint"):
            out[str(r["fingerprint"])] = {k: r.get(k) for k in ("verdict", "reason", "fix", "reviewer", "severity")}
    return out


def fonte_da_contesto(ctx) -> Fonte:
    """La cartella di --data: codice e dati nello stesso posto."""
    verdetti = {str(v["id"]): {"verdict": v.get("verdict"), "reason": v.get("reason"), "fix": v.get("fix"),
                               "reviewer": v.get("reviewer"), "severity": v.get("severity")}
                for v in ctx.stato.get("verdetti", [])}
    return Fonte(nome=ctx.dati.name, codice=ctx.dati, dati=ctx.dati, report=ctx.report, verdetti=verdetti)


def fonte_da_progetto(p: dict) -> Fonte:
    """Un progetto dell'elenco: il codice nella sua cartella, i report dove li tiene TCV."""
    from tcv import progetti
    dati = progetti.dati(p)
    codice = Path(p["percorso"])
    report = _leggi_json(dati / "tcv-report" / "report.json")
    verdetti = {**_verdetti_di(codice), **_verdetti_di(dati)} if dati != codice else _verdetti_di(dati)
    sorgente = str(p.get("sorgente") or "")
    github = sorgente.split(":", 1)[1] if sorgente.startswith("github:") else None
    return Fonte(nome=str(p.get("nome") or p.get("id")), codice=codice, dati=dati,
                 report=report if isinstance(report, dict) else None, verdetti=verdetti, progetto=p, github=github)


# ------------------------------------------------------------------ comandi da scrivere nel prompt
def _q(valore) -> str:
    return '"' + str(valore) + '"'


def lanciatore() -> str:
    """Come si lancia tcv su questo computer."""
    from tcv.claude import radice
    root = radice()
    if root is None:
        return "tcv"
    return _q(root / ("tcv.cmd" if sys.platform.startswith("win") else "tcv.sh"))


def _valore(v) -> str:
    s = str(v)
    return _q(s) if (not s or any(c.isspace() for c in s) or any(c in s for c in "&|<>^%\"'")) else s


class Comandi:
    """I comandi tcv di un progetto, con le cartelle giuste."""

    def __init__(self, fonte: Fonte):
        self.f = fonte

    def _con(self, cartella: Path, comando: str, **params) -> str:
        parti = ["tcv", comando] + [f"{k}={_valore(v)}" for k, v in params.items() if v is not None]
        return " ".join(parti) + f" --data {_q(cartella)}"

    def dati(self, comando: str, **params) -> str:
        """Un comando sui risultati, i verdetti e lo storico."""
        return self._con(self.f.dati, comando, **params)

    def codice(self, comando: str, **params) -> str:
        """Un comando che cambia i file del progetto (correzioni, CI, hook, impostazioni)."""
        return self._con(self.f.codice, comando, **params)

    def verifica(self) -> str:
        """La verifica di nuovo, dopo le modifiche."""
        if self.f.github:
            return "tcv scansioni.verifica --data " + _q(tr("<la tua copia di {repo}>", repo=self.f.github))
        if self.f.progetto is not None:
            return f"tcv progetti.verifica progetto={_valore(self.f.progetto['id'])} tutto=true"
        return self.dati("scansioni.verifica")


# ------------------------------------------------------------------ i risultati nel prompt
def risolvi_risultati(fonte: Fonte, valore: str | None) -> list[dict]:
    """Gli id del parametro findings (separati da virgola): id intero o almeno 4 caratteri dell'inizio."""
    scelti: list[dict] = []
    for pezzo in [x.strip() for x in str(valore or "").split(",") if x.strip()]:
        f = _un_risultato(fonte, pezzo)
        if f not in scelti:
            scelti.append(f)
    return scelti


def _corti(lista: list[dict]) -> str:
    return ", ".join(f'{str(f["fingerprint"])[:8]} "{f.get("tool")}/{f.get("rule_id")} {_dove(f)}"' for f in lista[:20])


def _un_risultato(fonte: Fonte, pezzo: str) -> dict:
    tutti = fonte.findings
    trovati = [f for f in tutti if str(f.get("fingerprint")) == pezzo]
    if not trovati and len(pezzo) >= 4:
        trovati = [f for f in tutti if str(f.get("fingerprint") or "").lower().startswith(pezzo.lower())]
    if len(trovati) == 1:
        return trovati[0]
    if trovati:
        raise ErrorePrompt("findings", pezzo, f"matches {len(trovati)}: {_corti(trovati)}; use the id", ambiguo=True)
    if fonte.report is None:
        raise ErrorePrompt("findings", pezzo, tr("ids di risultati, ma il progetto non ha ancora una scansione "
                                                "(prima: {comando})", comando=Comandi(fonte).verifica()))
    raise ErrorePrompt("findings", pezzo, "one of these: " + (_corti(tutti) or "nothing"))


def _dove(f: dict) -> str:
    return (f.get("path") or "-") + (f":{f['line']}" if f.get("line") else "")


def _messaggio(f: dict, massimo: int = MAX_MESSAGGIO) -> str:
    from tcv.esporta import pulito
    return pulito(messaggio_di(f), massimo)


def _segreto(f: dict) -> bool:
    return f.get("category") == "secret"


def _percorso_corto(f: dict) -> str:
    passi = [p for p in percorso_di(f) if isinstance(p, (list, tuple)) and len(p) >= 2]
    return " → ".join(f"{p[0]}:{p[1]}" for p in passi)


def voce_risultato(fonte: Fonte, f: dict, n: int, dettaglio: bool = False, gia: dict | None = None) -> list[str]:
    """Un risultato compatto: gravita', regola, dove, id; poi messaggio, percorso dei dati, verdetto, correzione.
    Di un segreto solo dove e regola: il messaggio e il codice possono contenerne un pezzo. `gia`: regola ->
    numero della voce che ha gia' detto come si corregge (la stessa frase non si ripete)."""
    from tcv.esporta import correzione, pulito
    righe = [f"{n}. [{f.get('severity')}] {f.get('tool')}/{f.get('rule_id')} — {_dove(f)} — id {f.get('fingerprint')}"]
    if _segreto(f):
        corpo = [tr("Segreto: il valore non si mostra. Va revocato o cambiato dove e' stato creato e letto da una "
                    "variabile d'ambiente.")] + _libreria(f) + _verdetto(fonte.verdetto(f))
        return righe + ["   " + x for x in corpo]
    corpo = [_messaggio(f)] + (_passi(f) if dettaglio else _passi_corti(f)) + _libreria(f)
    if dettaglio:
        codice = estratto(fonte, f)
        corpo += [tr("Il codice (> = la riga segnalata):")] + ["  " + x for x in codice] if codice else []
    corpo += _verdetto(fonte.verdetto(f))
    come = correzione(f)
    regola = (f.get("tool"), f.get("rule_id"), f.get("fixed_in"))
    if come and gia is not None and regola in gia:
        corpo.append(tr("Come si corregge: come al punto {n}.", n=gia[regola]))
    elif come:
        corpo.append(tr("Come si corregge: {come}", come=pulito(come, 900 if dettaglio else 700)))
        if gia is not None:
            gia[regola] = n
    return righe + ["   " + x for x in corpo]


def _passi(f: dict) -> list[str]:
    from tcv.esporta import pulito
    passi = [p for p in percorso_di(f) if isinstance(p, (list, tuple)) and len(p) >= 2]
    if not passi:
        return []
    righe = [tr("Percorso dei dati, da dove arriva l'input al punto pericoloso:")]
    for i, p in enumerate(passi, 1):
        testo = pulito(p[2], 120) if len(p) > 2 else ""
        righe.append(f"  {i}. {p[0]}:{p[1]}" + (f"  {testo}" if testo else ""))
    return righe


def _passi_corti(f: dict) -> list[str]:
    corto = _percorso_corto(f)
    return [tr("Percorso dei dati: {passi}", passi=corto)] if corto else []


def _libreria(f: dict) -> list[str]:
    if not f.get("package"):
        return []
    if f.get("fixed_in"):
        return [tr("Libreria {pacchetto} {versione}, corretta in {corretta}", pacchetto=f["package"],
                   versione=f.get("version") or "", corretta=f["fixed_in"])]
    return [tr("Libreria {pacchetto} {versione}, senza una versione corretta nota", pacchetto=f["package"],
               versione=f.get("version") or "")]


def _verdetto(rv: dict) -> list[str]:
    from tcv.esporta import pulito
    if not rv.get("verdict"):
        return []
    righe = [tr("Verdetto: {verdetto}", verdetto=rv["verdict"])
             + (f" — {pulito(rv.get('reason'), 240)}" if rv.get("reason") else "")]
    if rv.get("fix"):
        righe.append(tr("Correzione proposta nella revisione: {correzione}", correzione=pulito(rv["fix"], 240)))
    return righe


def estratto(fonte: Fonte, f: dict, attorno: int = 3) -> list[str]:
    """Le righe attorno al risultato (dal report o dal file), con i segreti coperti come negli altri report."""
    from tcv.report import contesto
    from tcv.tools.secrets import maschera
    if f.get("snippet"):
        righe = [(int(n), str(x)) for n, x in f["snippet"]]
    else:
        try:
            righe = contesto(fonte.codice, f.get("path"), f.get("line"), attorno=attorno)
        except (OSError, ValueError, TypeError):
            righe = []
    return [f"{'>' if n == f.get('line') else ' '}{n:>5}  {maschera(x.rstrip()[:200])}".rstrip() for n, x in righe]


def blocco_risultati(fonte: Fonte, scelti: list[dict], dettaglio: bool = False) -> list[str]:
    righe: list[str] = []
    gia: dict = {}
    for i, f in enumerate(scelti, 1):
        righe += voce_risultato(fonte, f, i, dettaglio, gia)
    return righe


# ------------------------------------------------------------------ pezzi comuni
def _quando(iso) -> str:
    from tcv.esporta import quando
    return quando(iso)


def _conti(findings: list[dict]) -> str:
    from tcv.esporta import conta, riga_conteggi
    return riga_conteggi(conta(findings))


def sezione_progetto(fonte: Fonte, c: Comandi) -> list[str]:
    righe = ["## " + tr("Il progetto"), "", tr("- Progetto: {nome}", nome=fonte.nome)]
    if fonte.github:
        righe.append(tr("- Repository: github:{repo}. La copia di TCV in {cartella} si azzera a ogni verifica: le "
                        "modifiche vanno fatte nella copia della persona (chiedile dov'e' se non lo sai).",
                        repo=fonte.github, cartella=_q(fonte.codice)))
    else:
        righe.append(tr("- Cartella del codice: {cartella}", cartella=_q(fonte.codice)))
    if fonte.dati != fonte.codice:
        righe.append(tr("- Dati di TCV per questo progetto (report, verdetti, storico): {cartella}",
                        cartella=_q(fonte.dati)))
    r = fonte.report
    if r is None:
        righe.append(tr("- Nessuna verifica ancora: comincia con `{comando}`.", comando=c.verifica()))
        return righe + [""]
    s = r.get("scores") or {}
    attivi = fonte.attivi()
    righe.append(tr("- Ultima verifica: {quando}, THE CODE VERIFIER {versione}: sicurezza {s}/100, probabili difetti "
                    "{q}/100.", quando=_quando(r.get("started")), versione=r.get("version") or "-",
                    s=s.get("security", "-"), q=s.get("quality", "-")))
    da_rivedere = sum(1 for f in attivi if not fonte.verdetto(f).get("verdict"))
    righe.append(tr("- Risultati attivi: {n} ({conti}); senza verdetto: {k}.", n=len(attivi), conti=_conti(attivi),
                    k=da_rivedere))
    base = fonte.dati / "tcv-report"
    righe.append(tr("- I report sono in {cartella}: report.json (tutti i dati), report.html (da aprire nel browser), "
                    "report.pdf e report.txt (tutto il report da leggere o stampare).", cartella=_q(base)))
    return righe + [""]


def sezione_comandi(c: Comandi, voci: list[tuple[str, str]]) -> list[str]:
    from tcv.claude import radice
    lancia = lanciatore()
    righe = ["## " + tr("Come si usa THE CODE VERIFIER"), ""]
    if lancia == "tcv":
        righe.append(tr("`tcv` e' installato con pip: i comandi qui sotto si lanciano cosi' come sono."))
    else:
        righe.append(tr("Nei comandi qui sotto `tcv` sta per {lanciatore}.", lanciatore=lancia)
                     + (" " + tr("In PowerShell: `& {lanciatore} ...`.", lanciatore=lancia)
                        if sys.platform.startswith("win") else ""))
    root = radice()
    if root is not None:
        righe.append(tr("Il manuale di tutti i comandi: {file}. Con `--json` l'uscita e' in JSON.",
                        file=_q(root / "AGENTS.md")))
    righe.append("")
    righe += [f"- `{cmd}`: {cosa}" for cmd, cosa in voci]
    return righe + [""]


def regole_comuni(*extra: str) -> list[str]:
    righe = ["## " + tr("Regole"), ""]
    righe += [f"- {x}" for x in extra]
    righe += ["- " + tr("Non scrivere mai il valore di un segreto (password, chiave, token) nelle risposte o nei file."),
              "- " + tr("Niente commit ne' push se la persona non lo chiede."),
              "- " + tr("Rispondi in italiano.")]
    return righe + [""]


def fatto(*voci: str) -> list[str]:
    return ["## " + tr("Quando hai finito"), ""] + [f"- {x}" for x in voci] + [""]


def passi(*voci: str) -> list[str]:
    return ["## " + tr("Cosa fare"), ""] + [f"{i}. {x}" for i, x in enumerate(voci, 1)] + [""]


def intestazione_risultati(titolo: str, n: int, totale: int) -> str:
    return "## " + tr("{titolo} ({n} di {totale})", titolo=titolo, n=n, totale=totale)


def altri(n: int, comando: str) -> list[str]:
    if n <= 0:
        return []
    return [tr("Altri {n} non sono nell'elenco: `{comando}` li mostra tutti.", n=n, comando=comando), ""]


def _gravita_minima(f: dict, minima: str) -> bool:
    return RANGO.get(str(f.get("severity")), 0) >= RANGO[minima]


def soglia_gate(fonte: Fonte) -> str | None:
    """La soglia [gate] fail_on del .tcv.toml del progetto (None se non c'e' o e' none)."""
    try:
        testo = (fonte.codice / ".tcv.toml").read_text(encoding="utf-8")
        from tcv.comandi import _config
        valore = _config(testo).effective()["gate"]["fail_on"]
    except (OSError, ValueError, KeyError, UnicodeDecodeError):
        return None
    return valore if valore in GRAVITA else None


# ------------------------------------------------------------------ le attivita'
@dataclass
class Richiesta:
    attivita: Attivita
    fonte: Fonte
    scelti: list[dict]                # i risultati dati con findings
    massimo: int
    gravita: str | None
    domanda: str | None


@dataclass
class Prompt:
    testo: str
    inclusi: list[dict]
    corrispondenti: int


def _scegli(lista: list[dict], massimo: int) -> tuple[list[dict], int]:
    return lista[:massimo], len(lista)


def _fix(r: Richiesta, c: Comandi) -> Prompt:
    f, minima = r.fonte, r.gravita or "high"
    if r.scelti:
        candidati = r.scelti
    else:
        candidati = [x for x in f.attivi() if f.verdetto(x).get("verdict") == "confirmed"
                     or (_gravita_minima(x, minima) and x.get("severity") != "info")]
        candidati.sort(key=lambda x: 0 if f.verdetto(x).get("verdict") == "confirmed" else 1)  # stabile
    inclusi, totale = _scegli(candidati, r.massimo)
    righe = [tr("Correggi nel codice i problemi trovati da THE CODE VERIFIER (TCV) in questo progetto: prima quelli "
                "confermati, poi i piu' gravi (gravita' {gravita} o piu'), gia' in ordine di urgenza.", gravita=minima),
             ""]
    righe += sezione_progetto(f, c)
    righe += sezione_comandi(c, [
        (c.dati("risultati.read", risultato="<id>"), tr("un risultato con il codice attorno, le note e il percorso dei "
                                                       "dati")),
        (c.dati("risultati.spiega", risultato="<id>"), tr("lo stesso risultato spiegato a parole, con la pagina della "
                                                          "regola")),
        (c.dati("verdetti.aggiungi", risultato="<id>", verdetto="false_positive", motivo="..."),
         tr("se il codice dimostra che non e' un problema: il verdetto con il motivo")),
        (c.verifica(), tr("la verifica di nuovo, dopo le modifiche")),
        (c.dati("risultati.list", nuovi="true"), tr("dopo la verifica: i risultati nuovi")),
    ])
    if not inclusi:
        righe += ["## " + tr("I problemi da correggere"), "",
                  tr("Nessun problema confermato o di gravita' {gravita} o piu' nell'ultima verifica.", gravita=minima)
                  if f.report is not None else tr("Prima la verifica (vedi sopra), poi i problemi da `{comando}`.",
                                                  comando=c.dati("risultati.list", gravita=minima)), ""]
    else:
        righe += [intestazione_risultati(tr("I problemi da correggere"), len(inclusi), totale), ""]
        righe += blocco_risultati(f, inclusi) + [""]
        righe += altri(totale - len(inclusi), c.dati("risultati.list", gravita=minima))
    righe += passi(
        tr("Per ogni problema apri il file alla riga indicata e leggi il codice attorno; se c'e' il percorso dei dati, "
           "seguilo da dove arriva il dato esterno fino al punto pericoloso."),
        tr("Prima di cambiare, decidi se e' un problema reale. Se il codice dimostra che non lo e', non toccarlo: salva "
           "il verdetto con il motivo (vedi i comandi)."),
        tr("Se e' reale, correggilo con la modifica piu' piccola che lo chiude davvero, come dice «Come si corregge» "
           "quando c'e'. Un problema alla volta."),
        tr("Dopo le modifiche lancia i collaudi del progetto, se ci sono, e controlla che passino come prima."),
        tr("Riverifica con `{comando}`: i problemi corretti devono risultare risolti e non ne devono comparire di "
           "nuovi.", comando=c.verifica()),
    )
    righe += _regole_correzione(inclusi)
    righe += fatto(
        tr("Ogni problema dell'elenco e' corretto (risolto alla nuova verifica) oppure ha un verdetto con il motivo."),
        tr("La nuova verifica non mostra problemi nuovi e i collaudi passano."),
        tr("Scrivi un riassunto breve: cosa hai cambiato, file per file, e cosa resta aperto con il perche'."),
    )
    return Prompt("\n".join(righe), inclusi, totale)


def _regole_correzione(inclusi: list[dict]) -> list[str]:
    extra = [tr("Non cambiare codice che non c'entra con questi problemi: niente rifacimenti, riformattazioni o "
                "aggiornamenti non chiesti."),
             tr("Non far sparire un problema vero con una soppressione o un commento `tcv: ignore`: servono solo per "
                "un falso positivo, con il motivo vero."),
             tr("Se una correzione cambia cio' che il programma fa per chi lo usa, o serve una decisione della "
                "persona, fermati e chiedi.")]
    if any(_segreto(f) for f in inclusi):
        extra.append(tr("Un segreto nel codice va revocato o cambiato dove e' stato creato (lo fa la persona), poi "
                        "letto da una variabile d'ambiente o da un file escluso da git; se e' gia' in un commit, "
                        "chiedi prima di riscrivere la storia di git."))
    return regole_comuni(*extra)


def _fix_one(r: Richiesta, c: Comandi) -> Prompt:
    f = r.fonte
    inclusi = r.scelti
    righe = [tr("Correggi nel codice questo risultato di THE CODE VERIFIER (TCV).") if len(inclusi) == 1 else
             tr("Correggi nel codice questi risultati di THE CODE VERIFIER (TCV), uno alla volta."), ""]
    righe += sezione_progetto(f, c)
    righe += sezione_comandi(c, [
        (c.dati("risultati.spiega", risultato=_corto(inclusi[0])), tr("il risultato spiegato, con il codice attorno e "
                                                                       "la pagina della regola")),
        (c.dati("risultati.read", risultato=_corto(inclusi[0])), tr("tutti i campi del risultato")),
        (c.dati("verdetti.aggiungi", risultato=_corto(inclusi[0]), verdetto="false_positive", motivo="..."),
         tr("se il codice dimostra che non e' un problema: il verdetto con il motivo")),
        (c.verifica(), tr("la verifica di nuovo, dopo le modifiche")),
    ])
    righe += ["## " + (tr("Il risultato") if len(inclusi) == 1 else tr("I risultati")), ""]
    righe += blocco_risultati(f, inclusi, dettaglio=True) + [""]
    righe += _pagina(inclusi[0])
    righe += passi(
        tr("Apri il file alla riga indicata e capisci cosa fa quel codice e da dove arrivano i dati."),
        tr("Se il codice dimostra che non e' un problema, non cambiarlo: salva il verdetto con il motivo."),
        tr("Altrimenti correggilo con la modifica piu' piccola che lo chiude davvero."),
        tr("Lancia i collaudi del progetto, se ci sono, e controlla che passino come prima."),
        tr("Riverifica con `{comando}`.", comando=c.verifica()),
    )
    righe += _regole_correzione(inclusi)
    righe += fatto(
        tr("Il risultato non c'e' piu' alla nuova verifica (o ha un verdetto con il motivo), senza problemi nuovi, e i "
           "collaudi passano."),
        tr("Scrivi in due righe cosa hai cambiato e perche' chiude il problema."),
    )
    return Prompt("\n".join(righe), inclusi, len(inclusi))


def _corto(f: dict) -> str:
    return str(f.get("fingerprint") or "")[:8]


def _pagina(f: dict) -> list[str]:
    """La pagina della regola (dati di TCV, nella lingua in uso): cosa significa e perche' e' un problema."""
    from tcv import pagine
    from tcv.esporta import pulito
    p = pagine.trova(f.get("tool"), f.get("rule_id"))
    if not p or p.get("nome") == "*":
        return []
    righe = ["## " + tr("La regola {regola}: {titolo}", regola=p["id"], titolo=p.get("titolo") or ""), ""]
    if p.get("significa"):
        righe.append(tr("- Cosa significa: {testo}", testo=pulito(p["significa"], 500)))
    if p.get("perche"):
        righe.append(tr("- Perche' e' un problema: {testo}", testo=pulito(p["perche"], 500)))
    return righe + [""]


def _review(r: Richiesta, c: Comandi) -> Prompt:
    f, minima = r.fonte, r.gravita or "medium"
    if r.scelti:
        candidati = r.scelti
    else:
        candidati = [x for x in f.attivi() if not f.verdetto(x).get("verdict") and _gravita_minima(x, minima)]
    inclusi, totale = _scegli(candidati, r.massimo)
    righe = [tr("Fai da revisore: per ogni risultato qui sotto decidi se e' un problema reale e salva il verdetto in "
                "TCV. In questa attivita' il codice non si cambia."), ""]
    righe += sezione_progetto(f, c)
    righe += sezione_comandi(c, [
        (c.dati("risultati.read", risultato="<id>"), tr("il codice attorno, le note e il percorso dei dati")),
        (c.dati("verdetti.aggiungi", risultato="<id>", verdetto="confirmed", motivo="...", revisore="claude-code"),
         tr("salva il verdetto (confirmed, false_positive o uncertain) con il motivo")),
        ("tcv run verdetti.jsonl --data " + _q(f.dati), tr("molti verdetti insieme, da un file con un comando per "
                                                          "riga: se una riga sbaglia non si salva niente")),
        (c.dati("risultati.list", da_rivedere="true"), tr("quelli ancora senza verdetto")),
    ])
    if not inclusi:
        righe += ["## " + tr("I risultati da rivedere"), "",
                  tr("Nessun risultato senza verdetto di gravita' {gravita} o piu'.", gravita=minima)
                  if f.report is not None else tr("Prima la verifica (vedi sopra), poi i risultati da `{comando}`.",
                                                  comando=c.dati("risultati.list", da_rivedere="true")), ""]
    else:
        righe += [intestazione_risultati(tr("I risultati da rivedere"), len(inclusi), totale), ""]
        righe += blocco_risultati(f, inclusi) + [""]
        righe += altri(totale - len(inclusi), c.dati("risultati.list", da_rivedere="true", gravita=minima))
    esempio = json.dumps({"id": "verdetti.aggiungi", "params": {"risultato": "<id>", "verdetto": "confirmed",
                                                               "motivo": "...", "revisore": "claude-code"}})
    righe += passi(
        tr("Per ogni risultato guarda il codice attorno e il percorso dei dati (`risultati.read`), poi apri il file e "
           "segui da dove arrivano i dati."),
        tr("Decidi: `confirmed` se e' un problema reale; `false_positive` solo se il codice dimostra che non lo e' "
           "(per esempio il valore viene da un elenco fisso); `uncertain` se manca il contesto per dirlo."),
        tr("Salva il verdetto con un motivo concreto, cio' che hai visto nel codice. Si possono aggiungere "
           "`gravita=` se la gravita' giusta e' un'altra e `correzione=\"...\"` con la correzione che proponi."),
        tr("Per molti verdetti scrivi `verdetti.jsonl`, una riga per verdetto, e lancia `tcv run`. Una riga:")
        + f"\n   `{esempio}`",
    )
    righe += regole_comuni(
        tr("Non modificare i file del progetto in questa attivita'."),
        tr("Un segreto trovato nel codice e' quasi sempre `confirmed`."),
        tr("Un verdetto vale finche' il codice segnalato non cambia: il motivo deve reggere da solo."))
    righe += fatto(
        tr("Ogni risultato dell'elenco ha un verdetto con il motivo."),
        tr("Scrivi un riassunto: quanti confermati, falsi positivi e incerti, e i confermati piu' gravi da correggere "
           "per primi (per correggerli: `tcv prompt.build activity=fix`)."),
    )
    return Prompt("\n".join(righe), inclusi, totale)


def _explain(r: Richiesta, c: Comandi) -> Prompt:
    f = r.fonte
    x = r.scelti[0]
    righe = [tr("Spiega questo risultato di THE CODE VERIFIER (TCV) a una persona che non programma."), ""]
    righe += sezione_progetto(f, c)
    righe += sezione_comandi(c, [
        (c.dati("risultati.spiega", risultato=_corto(x)), tr("il risultato spiegato da TCV: codice attorno, percorso "
                                                             "dei dati a parole, pagina della regola")),
        (c.dati("risultati.read", risultato=_corto(x)), tr("tutti i campi del risultato")),
    ])
    righe += ["## " + tr("Il risultato"), ""]
    righe += blocco_risultati(f, [x], dettaglio=True) + [""]
    righe += _pagina(x)
    righe += passi(
        tr("Lancia `risultati.spiega` (vedi sopra) e apri il file: guarda cosa fa davvero quel punto e da dove "
           "arrivano i dati."),
        tr("Scrivi la spiegazione in parole semplici, senza gergo (o spiegando ogni termine tecnico): cosa succede e "
           "dove; cosa potrebbe andare storto, con un esempio concreto; quanto e' probabile e grave in questo "
           "progetto; come si corregge, in breve."),
        tr("Se secondo te e' un falso positivo, dillo e spiega perche'; il verdetto si salva solo se la persona lo "
           "chiede."),
    )
    righe += regole_comuni(tr("Non modificare file."))
    righe += fatto(tr("Una spiegazione di al massimo 250 parole che una persona senza esperienza di programmazione "
                      "capisce, che finisce con la cosa da fare."))
    return Prompt("\n".join(righe), [x], 1)


def _gruppi(dipendenze: list[dict]) -> list[dict]:
    """Gli avvisi della stessa versione di un pacchetto in un gruppo (tcv.correzioni_dipendenze)."""
    from tcv.correzioni_dipendenze import gruppi
    from tcv.models import Finding
    oggetti = []
    for x in dipendenze:
        try:
            oggetti.append(Finding.from_dict(x))
        except (ValueError, TypeError, KeyError):
            continue
    try:
        return gruppi(oggetti)
    except Exception:  # una versione scritta in modo strano non ferma il prompt
        return []


def _deps(r: Richiesta, c: Comandi) -> Prompt:
    from tcv.esporta import frase_gruppo
    f = r.fonte
    dipendenze = [x for x in f.attivi() if x.get("category") == "dependency"]
    gruppi_ = _gruppi(dipendenze)
    senza_versione = [x for x in dipendenze if not (x.get("package") and x.get("version"))]
    inclusi, totale = _scegli(gruppi_, r.massimo)
    righe = [tr("Aggiorna le librerie con vulnerabilita' note trovate da TCV, una alla volta, senza rompere il "
                "progetto."), ""]
    righe += sezione_progetto(f, c)
    righe += sezione_comandi(c, [
        (c.codice("correzioni.list", regole="vulnerable-dependency"),
         tr("gli aggiornamenti che TCV sa fare da solo (stessa versione principale) e quelli da fare a mano")),
        (c.codice("correzioni.applica", regole="vulnerable-dependency") + " --dry-run",
         tr("cosa cambierebbe, senza scrivere")),
        (c.codice("correzioni.applica", regole="vulnerable-dependency"), tr("li applica ai file del progetto")),
        ("tcv dipendenze.controlla pacchetto=npm:nome@versione",
         tr("prima di installare una versione nuova: vulnerabilita', malware, eta' (manda solo nome e versione)")),
        (c.verifica(), tr("la verifica di nuovo, dopo gli aggiornamenti")),
    ])
    titolo = tr("Le librerie da aggiornare")
    if not inclusi and not senza_versione:
        righe += ["## " + titolo, "", tr("Nessuna dipendenza vulnerabile nell'ultima verifica.")
                  if f.report is not None else tr("Prima la verifica (vedi sopra)."), ""]
    else:
        righe += [intestazione_risultati(titolo, len(inclusi), totale), ""]
        for i, g in enumerate(inclusi, 1):
            alias = sorted({a for m in g["membri"] for a in (m.aliases or []) if str(a).startswith("CVE-")})[:5]
            righe.append(f"{i}. [{g['gravita']}] {frase_gruppo(g)}" + (f" — {', '.join(alias)}" if alias else ""))
        for x in senza_versione[:max(0, r.massimo - len(inclusi))]:
            righe.append(f"- [{x.get('severity')}] {x.get('tool')}/{x.get('rule_id')} — {_dove(x)} — "
                         f"{_messaggio(x, 200)}")
        righe.append("")
        righe += altri(totale - len(inclusi), c.dati("risultati.list", categoria="dependency", raggruppa="true"))
    righe += passi(
        tr("Prima le correzioni automatiche di TCV: `correzioni.list`, poi `correzioni.applica` con --dry-run per "
           "vedere il diff, poi senza. Il testo dice quali comandi lanciare per aggiornare i lockfile."),
        tr("Per le librerie che restano (spesso un salto di versione principale): aggiorna a mano il file delle "
           "dipendenze, leggi le note di rilascio per i cambiamenti che rompono, adatta il codice dove serve e "
           "rigenera il lockfile con il gestore del progetto."),
        tr("Lancia i collaudi del progetto dopo ogni libreria aggiornata."),
        tr("Riverifica con `{comando}`.", comando=c.verifica()),
    )
    righe += regole_comuni(
        tr("Una libreria alla volta: se qualcosa si rompe si sa cosa."),
        tr("Non aggiornare librerie che non sono nell'elenco."),
        tr("Se un aggiornamento chiede cambiamenti grossi al codice, fermati e chiedi alla persona."))
    righe += fatto(
        tr("Gli avvisi delle librerie aggiornate risultano risolti alla nuova verifica; per quelle che non si possono "
           "aggiornare, il motivo (per esempio nessuna versione corretta pubblicata)."),
        tr("I collaudi passano e il lockfile e' coerente con il file delle dipendenze."),
    )
    return Prompt("\n".join(righe), [g["peggiore"].to_dict() for g in inclusi], totale)


_COMPLESSITA = re.compile(r"complex", re.I)


def _complessita(f: dict) -> int:
    m = re.search(r"(\d+)", str(f.get("message") or ""))
    return int(m.group(1)) if m else 0


def _simplify(r: Richiesta, c: Comandi) -> Prompt:
    f = r.fonte
    if r.scelti:
        candidati = r.scelti
    else:
        candidati = [x for x in f.attivi() if x.get("tool") == "complexity"
                     or _COMPLESSITA.search(str(x.get("rule_id") or ""))
                     or str(x.get("rule_id")) in ("C901", "PLR0912", "PLR0915")]
        candidati.sort(key=lambda x: -_complessita(x))
    inclusi, totale = _scegli(candidati, r.massimo)
    soglia = None
    try:
        from tcv.comandi import _config
        soglia = _config((f.codice / ".tcv.toml").read_text(encoding="utf-8")).effective()["complexity"]["threshold"]
    except (OSError, ValueError, KeyError, UnicodeDecodeError):
        try:
            from tcv.comandi import _config
            soglia = _config("").effective()["complexity"]["threshold"]
        except (ValueError, KeyError):
            soglia = None
    righe = [tr("Riduci la complessita' delle funzioni piu' difficili da capire e da collaudare, senza cambiare cio' "
                "che fanno."), ""]
    righe += sezione_progetto(f, c)
    righe += sezione_comandi(c, [
        (c.dati("risultati.read", risultato="<id>"), tr("un risultato con il codice attorno")),
        (c.verifica(), tr("la verifica di nuovo, dopo le modifiche")),
    ])
    titolo = tr("Le funzioni da semplificare")
    if not inclusi:
        righe += ["## " + titolo, "", tr("Nessuna funzione oltre la soglia di complessita' nell'ultima verifica.")
                  if f.report is not None else tr("Prima la verifica (vedi sopra)."), ""]
    else:
        righe += [intestazione_risultati(titolo, len(inclusi), totale), ""]
        righe += [f"{i}. {_dove(x)} — {_messaggio(x, 200)} — id {x.get('fingerprint')}"
                  for i, x in enumerate(inclusi, 1)] + [""]
        righe += altri(totale - len(inclusi), c.dati("risultati.list", strumento="complexity"))
    righe += passi(
        tr("Prima di tutto lancia i collaudi del progetto e annota cosa passa: e' il riferimento."),
        tr("Se una funzione non ha collaudi, scrivine prima qualcuno che fissi cio' che fa adesso."),
        tr("Una funzione alla volta: estrai i pezzi con un compito chiaro in funzioni piccole con un nome che dice "
           "cosa fanno, togli i rami duplicati, usa ritorni anticipati invece di if annidati."),
        tr("Dopo ogni funzione rilancia i collaudi: devono passare gli stessi di prima."),
        tr("Riverifica con `{comando}`.", comando=c.verifica())
        + (" " + tr("La soglia di complessita' e' {soglia}.", soglia=soglia) if soglia else ""),
    )
    righe += regole_comuni(
        tr("Nessun cambiamento di comportamento, di nomi pubblici o di formati."),
        tr("Non toccare le funzioni che non sono nell'elenco, salvo i pezzi estratti."))
    righe += fatto(
        tr("Ogni funzione dell'elenco e' sotto la soglia alla nuova verifica, o c'e' scritto perche' non conviene "
           "dividerla."),
        tr("I collaudi passano come prima e non ci sono problemi nuovi."),
    )
    return Prompt("\n".join(righe), inclusi, totale)


def _situazione(report: dict | None) -> list[str]:
    """Nuovi e risolti rispetto alla verifica prima, strumenti falliti e mancanti."""
    if report is None:
        return []
    out = []
    b = report.get("baseline") or {}
    if b:
        out.append(tr("- Rispetto alla verifica prima: {nuovi} nuovi, {risolti} risolti.", nuovi=b.get("new", 0),
                      risolti=len(b.get("resolved_findings") or [])))
    strumenti = report.get("tools") or []
    falliti = [str(t.get("name")) for t in strumenti if t.get("state") == "failed"]
    mancanti = [str(t.get("name")) for t in strumenti if t.get("state") == "missing"]
    if falliti:
        out.append(tr("- Strumenti falliti: {nomi}.", nomi=", ".join(falliti)))
    if mancanti:
        out.append(tr("- Strumenti non installati: {nomi}.", nomi=", ".join(mancanti)))
    return out


def _release(r: Richiesta, c: Comandi) -> Prompt:
    f = r.fonte
    gate = soglia_gate(f)
    minima = r.gravita or gate or "high"
    bloccano = [x for x in f.attivi() if _gravita_minima(x, minima)]
    inclusi, totale = _scegli(bloccano, r.massimo)
    righe = [tr("Controlla se il progetto e' pronto per un rilascio e alla fine rispondi PRONTO o NON PRONTO, con i "
                "motivi. Il compito e' dire come stanno le cose: non correggere niente se la persona non lo chiede."),
             ""]
    righe += sezione_progetto(f, c)
    righe += sezione_comandi(c, [
        (c.verifica(), tr("la verifica completa con il codice di adesso")),
        (c.dati("risultati.list", gravita=minima), tr("cio' che supera la soglia")),
        (c.dati("risultati.read", risultato="<id>"), tr("un risultato con il codice attorno")),
        ("tcv strumenti.list stato=missing", tr("gli strumenti di analisi che mancano")),
        (c.codice("ci.mostra"), tr("se la CI di TCV c'e' ed e' aggiornata")),
    ])
    righe += ["## " + tr("La situazione adesso"), "",
              tr("- Soglia del gate ([gate] fail_on in .tcv.toml): {soglia}.", soglia=gate or tr("non impostata"))
              + (" " + tr("Qui si usa {gravita}.", gravita=minima) if minima != gate else "")]
    righe += _situazione(f.report) + [""]
    titolo = tr("Cosa blocca adesso")
    if not inclusi:
        righe += ["## " + titolo, "", tr("Niente di gravita' {gravita} o piu' nell'ultima verifica.", gravita=minima)
                  if f.report is not None else tr("Prima la verifica (vedi sopra)."), ""]
    else:
        righe += [intestazione_risultati(titolo, len(inclusi), totale), ""]
        righe += blocco_risultati(f, inclusi) + [""]
        righe += altri(totale - len(inclusi), c.dati("risultati.list", gravita=minima))
    righe += passi(
        tr("Rifai la verifica completa con il codice di adesso: `{comando}`.", comando=c.verifica()),
        tr("Guarda cosa supera la soglia ({gravita}): ognuno va corretto o giudicato con un verdetto e il motivo "
           "(`verdetti.aggiungi`); niente soppressioni senza un motivo vero.", gravita=minima),
        tr("Controlla la copertura: strumenti falliti o non installati che servirebbero a questo progetto; dillo se "
           "una parte del codice non e' stata analizzata."),
        tr("Controlla le dipendenze vulnerabili, i segreti e se la CI di TCV e' aggiornata (`ci.mostra`)."),
        tr("Lancia i collaudi del progetto."),
        tr("Rispondi PRONTO o NON PRONTO, con l'elenco di cio' che blocca (file:riga, regola, perche') e cosa fare "
           "per sbloccarlo."),
    )
    righe += regole_comuni()
    righe += fatto(
        tr("La risposta comincia con PRONTO o NON PRONTO, seguita dai motivi."),
        tr("La verifica di oggi e' in tcv-report/ (report.pdf si puo' allegare al rilascio)."),
    )
    return Prompt("\n".join(righe), inclusi, totale)


def _ci_setup(r: Richiesta, c: Comandi) -> Prompt:
    from tcv import ci
    from tcv.hooks import MARKER
    f = r.fonte
    stato_ci = ci.stato(f.codice)
    hook = f.codice / ".git" / "hooks" / "pre-commit"
    try:
        testo_hook = hook.read_text(encoding="utf-8", errors="replace")
    except OSError:
        testo_hook = ""
    gate = soglia_gate(f)
    fail_on = "low" if gate == "info" else (gate or "high")  # ci.installa non accetta info
    righe = [tr("Metti THE CODE VERIFIER nella CI di GitHub del progetto e nell'hook Git, cosi' i problemi nuovi si "
                "fermano prima di arrivare nel ramo principale."), ""]
    righe += sezione_progetto(f, c)
    righe += sezione_comandi(c, [
        (c.codice("ci.mostra"), tr("se c'e' gia' il workflow di TCV e di che versione")),
        (c.codice("ci.installa", fail_on=fail_on) + " --dry-run", tr("cosa scriverebbe, senza scrivere")),
        (c.codice("ci.installa", fail_on=fail_on), tr("scrive .github/workflows/tcv.yml")),
        (c.codice("ci.dependabot"), tr("scrive .github/dependabot.yml per gli ecosistemi del progetto")),
        (c.codice("settings.installa_hook", soglia="high"), tr("l'hook pre-commit che blocca i commit con problemi di "
                                                               "sicurezza nuovi")),
    ])
    if stato_ci.get("installato"):
        riga_ci = tr("- CI di TCV: installata, versione {versione}{aggiornata}.", versione=stato_ci.get("versione") or "?",
                     aggiornata="" if stato_ci.get("aggiornato") else tr(" (non aggiornata)"))
    elif (f.codice / ci.PERCORSO).is_file():
        riga_ci = tr("- C'e' un {file} che non e' di TCV: non va sostituito senza chiedere.", file=ci.PERCORSO)
    else:
        riga_ci = tr("- CI di TCV: non installata.")
    if MARKER in testo_hook:
        riga_hook = tr("- Hook Git di TCV: installato.")
    elif testo_hook:
        riga_hook = tr("- C'e' un altro hook pre-commit: non va sostituito (forza=true) senza chiedere.")
    else:
        riga_hook = tr("- Hook Git di TCV: non installato.")
    righe += ["## " + tr("La situazione adesso"), "", riga_ci, riga_hook,
              tr("- Repository Git: {si}.", si=tr("si'") if (f.codice / ".git").exists() else tr("no")),
              tr("- Soglia del gate ([gate] fail_on in .tcv.toml): {soglia}.", soglia=gate or tr("non impostata")), ""]
    righe += passi(
        tr("Guarda cosa c'e' (`ci.mostra`)."),
        tr("Il workflow: prima `ci.installa` con --dry-run, poi senza. `fail_on` e' la gravita' che fa fallire il "
           "controllo; `runner=self-hosted` se il progetto usa un runner suo."),
        tr("Dependabot per gli aggiornamenti delle dipendenze: `ci.dependabot`."),
        tr("L'hook che blocca i commit con problemi di sicurezza nuovi: `settings.installa_hook` (si salta una volta "
           "con `git commit --no-verify`)."),
        tr("Mostra alla persona i file scritti e i comandi git per il commit e il push; lanciali solo se te lo "
           "chiede."),
    )
    righe += regole_comuni(
        tr("GitHub Actions consuma minuti: nei repository privati puo' costare, dillo alla persona."),
        tr("Non cambiare altri file del progetto."))
    righe += fatto(
        tr("`.github/workflows/tcv.yml` e `.github/dependabot.yml` scritti, l'hook installato."),
        tr("La persona sa quali file aggiungere al commit e con quali comandi."),
    )
    return Prompt("\n".join(righe), [], 0)


def _handover(r: Richiesta, c: Comandi) -> Prompt:
    f = r.fonte
    candidati = [x for x in f.attivi() if _conta(x)]
    inclusi, totale = _scegli(candidati, r.massimo)
    righe = [tr("Scrivi un rapporto sullo stato di questo progetto da mandare a un'altra chat o a un collega che non "
                "sa niente di questo lavoro."), ""]
    righe += sezione_progetto(f, c)
    righe += sezione_comandi(c, [
        (c.verifica(), tr("se serve un quadro piu' fresco: la verifica di nuovo")),
        (c.dati("risultati.read", risultato="<id>"), tr("un risultato con il codice attorno")),
        (c.dati("scansioni.list"), tr("le verifiche passate, con i punteggi")),
    ])
    storia = _andamento(f)
    if storia:
        righe += [tr("Andamento del punteggio di sicurezza nelle ultime verifiche: {valori}.", valori=storia), ""]
    titolo = tr("I problemi principali")
    if not inclusi:
        righe += ["## " + titolo, "", tr("Nessun problema attivo che conta nel punteggio.")
                  if f.report is not None else tr("Prima la verifica (vedi sopra)."), ""]
    else:
        righe += [intestazione_risultati(titolo, len(inclusi), totale), ""]
        righe += blocco_risultati(f, inclusi) + [""]
        righe += altri(totale - len(inclusi), c.dati("risultati.list"))
    righe += passi(
        tr("Se i dati qui sopra sono vecchi, rifai la verifica; altrimenti usali cosi' come sono."),
        tr("Scrivi un messaggio autonomo in Markdown: in che stato e' il progetto (punteggi e cosa e' cambiato "
           "dall'ultima volta), i problemi principali con file:riga e perche' contano, cosa e' gia' stato rivisto o "
           "corretto, cosa fare adesso in ordine, dove sono i report (report.pdf si puo' allegare)."),
        tr("Mettilo in un blocco di codice, pronto da copiare."),
    )
    righe += regole_comuni(
        tr("Al massimo 350 parole."),
        tr("Percorsi relativi alla cartella del progetto, non quelli delle cartelle personali."),
        tr("Non modificare file."))
    righe += fatto(tr("Il messaggio pronto da incollare, e nient'altro."))
    return Prompt("\n".join(righe), inclusi, totale)


def _conta(f: dict) -> bool:
    from tcv.esporta import contano
    return contano(f)


def _andamento(f: Fonte) -> str:
    try:
        righe = (f.dati / ".tcv-history.jsonl").read_text(encoding="utf-8").splitlines()
        valori = [json.loads(x).get("security") for x in righe[-6:] if x.strip()]
    except (OSError, ValueError):
        return ""
    return " → ".join(str(v) for v in valori if v is not None)


def _question(r: Richiesta, c: Comandi) -> Prompt:
    f = r.fonte
    inclusi = r.scelti
    righe = [tr("Rispondi a questa domanda sui risultati di THE CODE VERIFIER (TCV) per questo progetto, usando i "
                "dati di TCV e il codice."), "", "## " + tr("La domanda"), "", str(r.domanda).strip(), ""]
    righe += sezione_progetto(f, c)
    righe += sezione_comandi(c, [
        ("tcv py domanda.py --data " + _q(f.dati), tr("uno script Python sui dati (sola lettura): nella conversazione "
                                                     "entra solo cio' che stampa")),
        (c.dati("risultati.list", gravita="medium") + " --json", tr("l'elenco filtrato (anche strumento=, percorso=, "
                                                                   "categoria=, nuovi=true)")),
        (c.dati("risultati.read", risultato="<id>"), tr("un risultato con il codice attorno e il percorso dei dati")),
    ])
    if f.report is not None:
        attivi = f.attivi()
        per_file: dict[str, int] = {}
        for x in attivi:
            per_file[str(x.get("path") or "-")] = per_file.get(str(x.get("path") or "-"), 0) + 1
        primi = sorted(per_file.items(), key=lambda kv: (-kv[1], kv[0]))[:5]
        righe += ["## " + tr("I numeri in breve"), "",
                  tr("- Attivi per gravita': {conti}.", conti=_conti(attivi)),
                  tr("- File con piu' risultati: {file}.", file=", ".join(f"{k} ({v})" for k, v in primi) or "-"), ""]
    if inclusi:
        righe += ["## " + tr("I risultati di cui parla la domanda"), ""] + blocco_risultati(f, inclusi) + [""]
    esempio = ("mostra(sql(\"select percorso, count(*) as n from risultati where stato = 'active' "
               "group by percorso order by n desc limit 5\"))")
    righe += passi(
        tr("Cerca nei dati invece di scorrere liste: scrivi uno script e lancialo con `tcv py`. Ha gia' `sql(...)`, "
           "`conteggi(\"gravita\")`, `peggiori(n)`, `file_piu_colpiti(n)`, `risultato(id)` e le viste `risultati`, "
           "`percorsi`, `verdetti`, `scansioni`. Esempio:") + f"\n   `{esempio}`",
        tr("Apri il codice quando la risposta dipende da cosa fa davvero."),
        tr("Se i dati non bastano per rispondere, dillo invece di indovinare."),
    )
    righe += regole_comuni(
        tr("Cita file:riga e l'id (i primi 8 caratteri) di ogni risultato che nomini."),
        tr("Non modificare file."))
    righe += fatto(tr("Una risposta diretta alla domanda, con le prove: file:riga, id e numeri presi dai dati."))
    return Prompt("\n".join(righe), inclusi, len(inclusi))


COSTRUTTORI = {"fix": _fix, "fix_one": _fix_one, "review": _review, "explain": _explain, "deps": _deps,
               "simplify": _simplify, "release": _release, "ci_setup": _ci_setup, "handover": _handover,
               "question": _question}


def _controlla(a: Attivita, scelti: list[dict], risultati: str | None, domanda: str | None) -> None:
    """findings e question come li vuole l'attivita'."""
    if a.risultati == "required" and not scelti:
        raise ErrorePrompt("findings", None, tr("l'id di un risultato (da risultati.list) per l'attivita' {attivita}",
                                                attivita=a.id))
    if a.id == "explain" and len(scelti) > 1:
        raise ErrorePrompt("findings", risultati, tr("un risultato solo per l'attivita' explain"))
    if a.risultati == "none" and scelti:
        raise ErrorePrompt("findings", risultati, tr("niente: l'attivita' {attivita} non usa findings",
                                                     attivita=a.id))
    if a.domanda and not str(domanda or "").strip():
        raise ErrorePrompt("question", domanda, tr("la domanda, per l'attivita' question"))


def costruisci(fonte: Fonte, attivita: str, risultati: str | None = None, massimo: int | None = None,
               gravita: str | None = None, domanda: str | None = None) -> dict:
    """Il prompt di un'attivita' con i suoi dati: testo, risultati inclusi, quanti corrispondevano, caratteri.
    I valori sbagliati sono ErrorePrompt (parametro, valore, cosa va bene)."""
    a = PER_ID[attivita]
    if massimo is not None and not 1 <= massimo <= MAX_TETTO:
        raise ErrorePrompt("max_findings", massimo, f"an integer from 1 to {MAX_TETTO}")
    scelti = risolvi_risultati(fonte, risultati)
    _controlla(a, scelti, risultati, domanda)
    r = Richiesta(a, fonte, scelti, massimo or a.massimo or MAX_PREDEFINITO, gravita, domanda)
    p = COSTRUTTORI[a.id](r, Comandi(fonte))
    testo = f"# {tr(a.titolo)} — {fonte.nome}\n\n" + p.testo.rstrip() + "\n"
    return {"activity": a.id, "title": tr(a.titolo), "project": fonte.nome, "path": str(fonte.codice),
            "data": str(fonte.dati), "language": "en" if inglese() else "it",
            "findings_included": len(p.inclusi), "findings_matching": p.corrispondenti,
            "findings": [str(x.get("fingerprint")) for x in p.inclusi if x.get("fingerprint")],
            "characters": len(testo), "prompt": testo}
