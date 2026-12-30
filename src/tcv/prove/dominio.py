"""Le prove: perche' un dato che arriva da fuori e' gia' stato reso sicuro, e per quale tipo di pericolo.

Un valore di testo e' una fila di pezzi: testo scritto nel codice (str) e dati (Dato). Ogni dato porta le sue prove
(Prova): un numero, un elenco fisso, un nome di file senza cartelle, un testo con l'escape... Senza prove un dato e'
ignoto, e un pezzo ignoto basta a non dire niente di tutto il valore. La stessa prova non vale dappertutto:
`motivi_sicuri(tipo, valore)` guarda il tipo di pericolo e il punto in cui il pezzo finisce (html.escape dentro un
attributo tra virgolette va bene, dentro <script> no; shlex.quote dopo «bash -c» non protegge niente).

Regola del modulo: nel dubbio None. Chi lo usa abbassa un risultato solo con dei motivi in mano.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Hashable, Iterable
from dataclasses import dataclass, field, replace
from itertools import product

from tcv.lingua import M_, Testo, unisci
from tcv.tools.flow_base import EXTRA_CHARS, anchored_chars, contesto_html

# "cartella": svuotare, elencare o creare cartelle, dove anche un nome come ".." fa danno.
# "argomento": un pezzo di comando che la shell legge dopo altri. "external": un indirizzo aperto con il programma di sistema, dove conta il protocollo;
# "external-sito": una pagina caricata nella finestra del programma, dove conta anche il sito.
TIPI = ("shell", "code", "deserialization", "sql", "path", "cartella", "url", "redirect", "html", "external", "external-sito", "argomento",
        "regex")
MAX_VARIANTI = 12
SITO = {"hostname", "host", "netloc", "origin"}
RICHIESTA = "richiesta"
GIUNTO = "\x02"   # la giunzione di os.path.join e di Path / x: un pezzo assoluto dopo di lei butta via cio' che precede
OSCURO = "\x00"   # testo del codice che qui non si conosce: dopo di lui non si sa se si e' fra virgolette
IGNOTO_QUI = "\x01"


@dataclass(frozen=True)
class Motivo:
    testo: Testo
    file: str
    riga: int


@dataclass(frozen=True)
class Prova:
    """Cosa si sa di un dato. `come`:
    numero, elenco (uno dei valori scritti nel codice), scritto (testo del codice), programma (cartella o indirizzo
    scelti da chi avvia il programma), caratteri (solo lettere, cifre e `simboli`), nome (un nome senza cartelle, ma
    puo' essere ".."), nome-pulito (mai ".."), dentro (percorso controllato dentro una cartella), senza (non contiene
    `simboli`), senza-testo (lo stesso, ma solo se e' un testo e non una lista), testo (non e' una lista), html, html-testo (escape senza virgolette), html-pulito (ripulito da una libreria), shell, sql
    (escape della libreria del database), percento (codifica degli indirizzi; percento-js lascia l'apice), host (sito controllato), protocollo (http, https o mailto), interno
    (indirizzo del programma stesso), firmato (scritto dal programma: la firma e' controllata), elementi (ogni elemento ha le prove `interne`),
    regex (i segni speciali delle espressioni regolari protetti), barra (il percorso di un indirizzo che ha un sito:
    comincia con una barra), nodo e calcolo (un pezzo di una formula, e la formula intera, con dentro solo conti)."""
    come: str
    motivi: tuple[Motivo, ...] = ()
    simboli: str = ""
    interne: tuple[Prova, ...] = ()


@dataclass(frozen=True)
class Dato:
    chi: Hashable = None        # da dove viene: serve a riconoscerlo quando un controllo ne parla
    prove: tuple[Prova, ...] = ()
    risolto: bool = False       # percorso passato da resolve(), realpath, abspath: senza ".." e assoluto
    da: Hashable = None         # il percorso da cui e' stato risolto (chiave_di)
    testo: bool = False         # e' di certo un testo (in JavaScript un parametro della richiesta puo' essere una lista)


Pezzi = tuple  # di str e Dato


@dataclass(frozen=True)
class Elenco:
    """Lista, tupla, insieme o dizionario: cosa possono valere gli elementi e le chiavi."""
    elementi: frozenset
    chiavi: frozenset | None = None
    campi: tuple[tuple[str, frozenset], ...] = ()   # dizionario con chiavi scritte nel codice
    nome: str = ""


@dataclass(frozen=True)
class Oggetto:
    """Qualcosa che non e' un testo: la richiesta web, un indirizzo scomposto, un modello convalidato."""
    tipo: str
    dati: Hashable = None


Valore = frozenset
IGNOTO: Valore = frozenset({(Dato(),)})
INERTI = {"numero", "elenco", "scritto"}


def scritto(testo: str) -> Valore:
    return frozenset({(testo,) if testo else ()})


def dato(chi: Hashable = None, *prove: Prova, **altro) -> Valore:
    return frozenset({(Dato(chi, prove, **altro),)})


def provato(come: str, *motivi: Motivo, simboli: str = "") -> Valore:
    return dato(None, Prova(come, motivi, simboli))


def di_testo(v: Valore) -> bool:
    return all(isinstance(a, tuple) for a in v)


def normale(pezzi: Iterable[str | Dato]) -> Pezzi:
    """I pezzi con i testi vicini uniti."""
    out: list[str | Dato] = []
    for p in pezzi:
        if isinstance(p, str) and out and isinstance(out[-1], str):
            out[-1] += p
        elif p != "":
            out.append(p)
    return tuple(out)


def testo_scritto(a) -> str | None:
    """Il testo di una variante fatta solo di testo del codice, se si conosce."""
    if isinstance(a, tuple) and all(isinstance(p, str) for p in a):
        return "".join(a)
    return None


def testi(v: Valore) -> list[str] | None:
    """I testi che il valore puo' avere, se sono tutti scritti nel codice."""
    trovati = [testo_scritto(a) for a in v]
    return None if any(t is None for t in trovati) else sorted(t for t in trovati if t is not None)


def _tutto_inerte(a) -> bool:
    return isinstance(a, tuple) and all(isinstance(p, str) or inerte(p) is not None for p in a)


def inerte(d: Dato) -> tuple[Motivo, ...] | None:
    """I motivi per cui il dato non puo' portare testo scelto da fuori (numero, elenco fisso, testo del codice)."""
    return next((p.motivi for p in d.prove if p.come in INERTI), None)


def _motivi_inerti(a: Pezzi) -> tuple[Motivo, ...]:
    return tuple(m for p in a if isinstance(p, Dato) for m in inerte(p) or ())


def unione(valori: Iterable[Valore]) -> Valore:
    """Un valore che puo' essere uno qualunque di questi."""
    tutte = _senza_doppioni(frozenset().union(*valori))
    if len(tutte) <= MAX_VARIANTI:
        return tutte or IGNOTO
    return raccogli(tutte)


def _senza_doppioni(v: Valore) -> Valore:
    """Lo stesso dato visto con prove diverse su strade diverse: restano le prove comuni."""
    per_chi: dict[Hashable, list[Dato]] = {}
    for a in v:
        if isinstance(a, tuple) and len(a) == 1 and isinstance(a[0], Dato) and a[0].chi is not None:
            per_chi.setdefault(a[0].chi, []).append(a[0])
    ripetuti = {k: d for k, d in per_chi.items() if len(d) > 1}
    if not ripetuti:
        return v
    resto = {a for a in v if not (isinstance(a, tuple) and len(a) == 1 and isinstance(a[0], Dato) and a[0].chi in ripetuti)}
    uniti = {(replace(d[0], prove=prove_comuni([x.prove for x in d]), testo=all(x.testo for x in d)),) for d in ripetuti.values()}
    return frozenset(resto | uniti)


def _innocua(prove: tuple[Prova, ...]) -> Prova | None:
    return next((q for q in prove if q.come in INERTI), None)


def _simile(p: Prova, prove: tuple[Prova, ...]) -> Prova | None:
    """Lo stesso controllo di `p` fatto su un'altra strada, o un dato innocuo di suo."""
    return next((q for q in prove if q.come == p.come and q.interne == p.interne
                 and (q.simboli == p.simboli or p.come == "caratteri")), None) or _innocua(prove)


def _motivi_di_tutte(prove: Iterable[Prova]) -> tuple[Motivo, ...]:
    return tuple(dict.fromkeys(m for q in prove for m in q.motivi))[:4]


def prove_comuni(tutte: list[tuple[Prova, ...]]) -> tuple[Prova, ...]:
    """Cio' che e' provato su tutte le strade. Lo stesso tipo di controllo fatto in punti diversi (due rami, due
    `case`) vale come uno solo, con i motivi di tutti; per i caratteri, l'insieme piu' largo. Un testo scritto nel codice
    e' innocuo quanto uno controllato: `if p != BASE and not p.startswith(BASE + os.sep): abort(403)`."""
    uguali = tuple(p for p in tutte[0] if all(p in x for x in tutte[1:]))
    out = list(uguali)
    for p in dict.fromkeys(p for x in tutte for p in x if p.come not in INERTI):
        if any(q.come == p.come for q in out):
            continue
        simili = [q for x in tutte if (q := _simile(p, x)) is not None]
        if len(simili) == len(tutte):
            simboli = "".join(sorted({c for q in simili if q.come == p.come for c in q.simboli})) if p.come == "caratteri" else p.simboli
            out.append(Prova(p.come, _motivi_di_tutte(simili), simboli, p.interne))
    if _innocua(tuple(out)) is None:  # un numero di qua, un elenco di la'
        fermi = [q for x in tutte if (q := _innocua(x)) is not None]
        if len(fermi) == len(tutte):
            out.append(Prova("elenco", _motivi_di_tutte(fermi), "vuoto" if any(q.simboli == "vuoto" for q in fermi) else ""))
    return tuple(out)


def raccogli(v: Valore) -> Valore:
    """Un solo dato al posto di troppe varianti: resta provato solo se nessuna porta testo da fuori."""
    if all(_tutto_inerte(a) for a in v):
        motivi = dict.fromkeys(m for a in v for m in _motivi_inerti(a))
        return provato("elenco" if motivi else "scritto", *motivi)
    return IGNOTO


def concatena(*valori: Valore) -> Valore:
    """I testi messi uno dietro l'altro, in tutte le combinazioni."""
    if not all(di_testo(v) for v in valori):
        valori = tuple(v if di_testo(v) else IGNOTO for v in valori)
    quante = 1
    for v in valori:
        quante *= len(v)
    if quante > MAX_VARIANTI:
        valori = tuple(raccogli(v) if len(v) > 1 else v for v in valori)
    return frozenset(normale(p for a in combinazione for p in a) for combinazione in product(*valori))


def conserva(v: Valore, tiene: Iterable[str]) -> Valore:
    """Il valore dopo un'operazione che tiene solo alcune prove (una fetta, strip): le altre si perdono."""
    tiene = {"numero", "elenco", "scritto", *tiene}
    out = set()
    for a in v:
        if not isinstance(a, tuple):
            return IGNOTO
        nuovi = [p if isinstance(p, str) else Dato(None, tuple(x for x in p.prove if x.come in tiene)) for p in a]
        out.add(normale(nuovi))
    return frozenset(out)


def elementi_di(v: Valore) -> Valore:
    """Cosa si trova scorrendo il valore."""
    out: list[Valore] = []
    for a in v:
        if isinstance(a, Elenco):
            out.append(a.chiavi if a.chiavi is not None else a.elementi)
        elif isinstance(a, tuple) and len(a) == 1 and isinstance(a[0], Dato):
            interne = tuple(i for p in a[0].prove if p.come == "elementi" for i in p.interne)
            semplici = tuple(p for p in a[0].prove if p.come in (*INERTI, "caratteri"))
            out.append(dato(None, *interne, *semplici))
        elif (t := testo_scritto(a)) is not None:
            out.append(frozenset({(c,) for c in t}) if 0 < len(t) <= MAX_VARIANTI else provato("scritto"))
        else:
            return IGNOTO
    return unione(out) if out else IGNOTO


# ------------------------------------------------------------------ lo stato: variabili e fatti provati
def chiave_di(a) -> Hashable:
    """Il nome di un testo per i fatti: gli stessi pezzi, con i dati riconosciuti da dove vengono. None se un pezzo
    non si riconosce."""
    if not isinstance(a, tuple) or not a:
        return None
    if any(isinstance(p, Dato) and p.chi is None for p in a):
        return None
    if not any(isinstance(p, Dato) for p in a):
        return None
    return tuple(p if isinstance(p, str) else ("dato", _di_chi(p.chi)) for p in a)


@dataclass
class Stato:
    """Le variabili in un punto del programma e cio' che i controlli superati fin li' hanno provato.

    Un testo non cambia mai: cio' che un controllo prova di un dato resta vero per ogni variabile che lo contiene,
    anche costruita prima del controllo."""
    nomi: dict[str, Valore] = field(default_factory=dict)
    fatti: dict[Hashable, tuple[Prova, ...]] = field(default_factory=dict)
    condizioni: dict[str, tuple] = field(default_factory=dict)  # ok = x in ELENCO: la prova arriva con `if ok`

    def copia(self) -> Stato:
        return Stato(dict(self.nomi), dict(self.fatti), dict(self.condizioni))

    def prova(self, a, p: Prova) -> None:
        """Il controllo superato dice `p` di questo testo (una variante sola, riconoscibile)."""
        k = chiave_di(a)
        if k is not None and p not in self.fatti.get(k, ()):
            self.fatti[k] = (*self.fatti.get(k, ()), p)

    def visto(self, v: Valore) -> Valore:
        """Il valore con le prove raccolte fin qui."""
        return frozenset(applica(a, self.fatti) for a in v) if self.fatti else v


def applica(a, fatti: dict[Hashable, tuple[Prova, ...]]):
    """Una variante con i fatti che la riguardano, tutta intera (percorso dentro una cartella) o pezzo per pezzo."""
    if isinstance(a, Elenco):
        elementi = frozenset(applica(x, fatti) for x in a.elementi)
        campi = tuple((k, frozenset(applica(x, fatti) for x in v)) for k, v in a.campi)
        return a if elementi == a.elementi and campi == a.campi else replace(a, elementi=elementi, campi=campi)
    if isinstance(a, Oggetto):
        return _applica_a_oggetto(a, fatti)
    if not isinstance(a, tuple) or all(isinstance(p, str) or p.chi is None for p in a):
        return a
    if len(a) > 1 and (k := chiave_di(a)) in fatti and k is not None:
        return (Dato(k, fatti[k]),)
    return tuple(p if isinstance(p, str) or not (nuovi := _nuove(p, fatti)) else replace(p, prove=(*p.prove, *nuovi))
                 for p in a)


def _applica_a_oggetto(a: Oggetto, fatti: dict[Hashable, tuple[Prova, ...]]) -> Oggetto:
    dati = a.dati
    if a.tipo == "indirizzo" and isinstance(dati, frozenset):
        dati = frozenset(applica(x, fatti) for x in dati)
    elif a.tipo == "campi" and isinstance(dati, tuple):
        dati = tuple((k, frozenset(applica(x, fatti) for x in v)) for k, v in dati)
    elif a.tipo == "tupla" and isinstance(dati, tuple):
        dati = tuple(frozenset(applica(x, fatti) for x in v) for v in dati)
    return a if dati == a.dati else replace(a, dati=dati)


def _nuove(d: Dato, fatti: dict[Hashable, tuple[Prova, ...]]) -> tuple[Prova, ...]:
    if d.chi is None:
        return ()
    da_testo = d.chi != _di_chi(d.chi)
    return tuple(p for p in fatti.get((("dato", _di_chi(d.chi)),), ()) if p not in d.prove and not (da_testo and p.come == "senza-testo"))


def chiave_indirizzo(dati) -> Hashable:
    """Il nome dell'indirizzo scomposto da urlsplit() o new URL(), se si riconosce."""
    a = next(iter(dati)) if isinstance(dati, frozenset) and len(dati) == 1 else None
    return a if isinstance(a, tuple) and testo_scritto(a) is not None else chiave_di(a)


def pezzo_di_indirizzo(quale: str, tipo: str, dati) -> Valore | None:
    """Il testo del sito (`tipo`: hostname, netloc...) o del percorso di un indirizzo: lo stesso ogni volta che si legge."""
    k = chiave_indirizzo(dati)
    if k is None:
        return None
    return dato((quale, tipo, k) if quale == "sito-di" else (quale, k), testo=True)


def con_la_barra(percorso: Valore, dati) -> Valore:
    """Il percorso di un indirizzo di cui si e' controllato il sito: comincia con una barra, o e' vuoto."""
    siti = [a for a in dati if testo_scritto(a) != ""] if isinstance(dati, frozenset) else []
    if not siti or not all(isinstance(a, tuple) and len(a) == 1 and isinstance(a[0], Dato) and any(True for _ in _con(a[0], "host")) for a in siti):
        return percorso
    return frozenset((replace(a[0], prove=(*a[0].prove, Prova("barra"))),) for a in percorso)


def _di_chi(chi: Hashable) -> Hashable:
    """String(x) e x sono lo stesso testo: cio' che si prova dell'uno vale per l'altro."""
    return chi[1] if isinstance(chi, tuple) and len(chi) == 2 and chi[0] == "testo" else chi


def reso_testo(d: Dato) -> Dato:
    """Il dato dopo String(x) o dentro un testo piu' grande. Se poteva essere una lista, un controllo che valeva solo
    per i testi (`x.includes("..")`) non vale piu'."""
    if e_testo(d):
        return replace(d, testo=True)
    return replace(d, testo=True, chi=None if d.chi is None else ("testo", d.chi),
                   prove=tuple(p for p in d.prove if p.come != "senza-testo"))


def e_testo(d: Dato) -> bool:
    return d.testo or any(p.come == "testo" for p in d.prove)


def parla_di(k: Hashable, chi: Hashable) -> bool:
    """La chiave (o un suo pezzo) e' un campo di quell'oggetto, o una sua fetta."""
    if not isinstance(k, tuple):
        return False
    return (len(k) > 2 and k[0] in ("campo", "fetta") and k[1] == chi) or any(parla_di(x, chi) for x in k)


def unisci_stati(stati: list[Stato | None]) -> Stato | None:
    """Lo stato dove i rami si ritrovano: un fatto vale dopo solo se vale in tutti i rami; cio' che un ramo solo ha
    provato resta scritto nei valori di quel ramo."""
    vivi = [s for s in stati if s is not None]
    if not vivi:
        return None
    if len(vivi) == 1:
        return vivi[0].copia()
    comuni = {k: prove_comuni([s.fatti.get(k, ()) for s in vivi]) for k in vivi[0].fatti}
    comuni = {k: v for k, v in comuni.items() if v}
    nomi: dict[str, Valore] = {}
    visti = [{n: s.visto(v) for n, v in s.nomi.items()} if s.fatti != comuni else s.nomi for s in vivi]
    for n in {n for x in visti for n in x}:
        nomi[n] = unione([x.get(n, IGNOTO) for x in visti])
    condizioni = {n: c for n, c in vivi[0].condizioni.items() if all(s.condizioni.get(n) == c for s in vivi)}
    return Stato(nomi, comuni, condizioni)


def anonimo(v: Valore) -> Valore:
    """Il valore senza il ricordo di dove nasce: a ogni giro di un ciclo il dato e' un altro."""
    def pezzo(p):
        return p if isinstance(p, str) or _stabile(p.chi) else Dato(None, p.prove, p.risolto)

    def variante(a):
        if isinstance(a, Elenco):
            return replace(a, elementi=anonimo(a.elementi), campi=tuple((k, anonimo(x)) for k, x in a.campi),
                           chiavi=None if a.chiavi is None else anonimo(a.chiavi))
        return tuple(pezzo(p) for p in a) if isinstance(a, tuple) else a
    return frozenset(variante(a) for a in v)


def _stabile(chi: Hashable) -> bool:
    """I dati della richiesta sono gli stessi per tutta la richiesta."""
    return isinstance(chi, tuple) and bool(chi) and chi[0] == "richiesta"


# ------------------------------------------------------------------ prove che nascono da un modello di testo
def prova_da_modello(modello: str, opzioni_sicure: bool, intero: bool, motivo: Motivo) -> Prova | None:
    """Cosa prova un'espressione regolare superata. `intero`: il confronto copre tutto il testo (fullmatch)."""
    if not opzioni_sicure or re.search(r"\(\?(?!:|P<|<\w)", modello) or re.search(r"\\[nrvfx0uUtN]", modello):
        return None
    corpo = modello
    if intero:
        corpo = f"^(?:{modello.removeprefix('^').removesuffix('$')})$"
    simboli = anchored_chars(re.sub(r"\(\?P?<\w+>", "(?:", corpo))
    if simboli is None:
        return None
    speciali = "".join(sorted({c for c in simboli if not c.isalnum()}))
    if set(simboli) and set(simboli) <= set("0123456789"):
        return Prova("numero", (motivo,))
    senza_lettere = (Prova("senza-lettere"),) if speciali and all(c.isdigit() or not c.isalnum() for c in simboli) else ()
    return Prova("caratteri", (motivo,), speciali, senza_lettere)


# ------------------------------------------------------------------ e' sicuro per questo pericolo?
def _quello_che_manca(d: Dato) -> dict[str, tuple[Motivo, ...]]:
    """I simboli che di certo non ci sono piu' (tolti o sostituiti), con il motivo."""
    return {p.simboli: p.motivi for p in _con(d, "senza", *(["senza-testo"] if e_testo(d) else []))}


def prove_da_vietati(modello: str, motivo: Motivo) -> list[Prova]:
    """Cosa si sa di un testo in cui l'espressione regolare NON trova niente: `[^a-z0-9]` -> solo lettere e cifre;
    `[/\\\\]|\\.\\.` -> niente barre e niente "..". """
    if m := re.fullmatch(r"\[\^((?:\\.|[^\]\\])+)\]\+?", modello):
        p = prova_da_modello(f"^[{m.group(1)}]*$", True, False, motivo)
        return [p] if p is not None else []
    out = []
    for parte in re.split(r"(?<!\\)\|(?![^\[]*\])", modello):
        if m := re.fullmatch(r"\[((?:\\.|[^\]\\^-])+)\]\+?", parte):
            out += [Prova("senza", (motivo,), c) for c in re.findall(r"\\?([^\w\s])", m.group(1))]
        elif parte in (r"\.\.", r"[.][.]", r"\.{2}", r"\.{2,}", r"\.\.+"):
            out.append(Prova("senza", (motivo,), ".."))
        elif m := re.fullmatch(r"\\?([^\w\s.*+?()\[\]{}^$|])|\\([^\w\s])", parte):
            out.append(Prova("senza", (motivo,), m.group(1) or m.group(2)))
    return out


def motivi_sicuri(tipo: str, v: Valore) -> tuple[Motivo, ...] | None:
    """I motivi per cui il valore non e' pericoloso per quel tipo di operazione; () se e' tutto testo del codice;
    None se un pezzo non e' provato."""
    motivi: dict[Motivo, None] = {}
    controllo = _CONTROLLI[tipo]
    for a in v:
        if isinstance(a, Elenco):
            trovati = motivi_sicuri(tipo, a.elementi)
        elif isinstance(a, Oggetto) and a.tipo == "indirizzo" and isinstance(a.dati, frozenset) and tipo in ("url", "redirect"):
            trovati = motivi_sicuri(tipo, a.dati)
        elif isinstance(a, tuple):
            trovati = controllo(a)
        else:
            trovati = None
        if trovati is None:
            return None
        motivi.update(dict.fromkeys(trovati))
    return tuple(motivi)


def _pezzo_per_pezzo(a: Pezzi, va_bene: Callable[[Dato, int], tuple[Motivo, ...] | None]) -> tuple[Motivo, ...] | None:
    out: list[Motivo] = []
    for i, p in enumerate(a):
        if isinstance(p, str):
            continue
        motivi = inerte(p)
        if motivi is None:
            motivi = va_bene(p, i)
        if motivi is None:
            return None
        out += motivi
    return tuple(out)


def _prima(a: Pezzi, i: int) -> str:
    """Il testo prima del pezzo, con un segno al posto dei dati."""
    return "".join(p if isinstance(p, str) else _segno(p) for p in a[:i]).replace(GIUNTO, "/")


def _segno(d: Dato) -> str:
    if any(p.come in ("scritto", "elenco") for p in d.prove):
        return OSCURO
    if any(p.come in ("numero", "caratteri") for p in d.prove):
        return "x"
    return "x" if d.prove else IGNOTO_QUI


def _con(d: Dato, *come: str) -> Iterable[Prova]:
    return (p for p in d.prove if p.come in come)


def _con_simboli(d: Dato, ammessi: Iterable[str]) -> tuple[Motivo, ...] | None:
    return next((p.motivi for p in _con(d, "caratteri") if set(p.simboli) <= set(ammessi)), None)


# --- comandi
# Programmi che eseguono di nuovo il testo che ricevono: li' le virgolette di shlex.quote spariscono al primo passaggio.
_INTERPRETE = re.compile(
    r"(?<![\w-])(?:(?:ba|z|da|k|a)?sh(?:\.exe)?\s+(?:-\w+\s+)*-\w*c\b"
    r"|(?:python[\d.]*|perl|ruby|node|php)\s+(?:-\w+\s+)*-[cer]\b"
    r"|(?:eval|ssh|xargs|su|watch|parallel|powershell|pwsh|cmd|awk|sed)(?:\.exe)?(?![\w-]))|\s-exec\b", re.IGNORECASE)


def _shell(a: Pezzi) -> tuple[Motivo, ...] | None:
    def va_bene(d: Dato, i: int):
        prima = _prima(a, i)
        comando = re.split(r"[;&|\n(`]", prima)[-1].strip()
        if not comando or IGNOTO_QUI in prima:
            return None  # e' il dato a scegliere il programma
        motivi = _con_simboli(d, EXTRA_CHARS["shell"])
        if motivi is not None and not _INTERPRETE.search(prima):
            return motivi
        protetto = next((p.motivi for p in _con(d, "shell")), None)
        if protetto is None or OSCURO in prima or _tra_virgolette(prima) or _INTERPRETE.search(prima):
            return None
        return protetto
    return _pezzo_per_pezzo(a, va_bene)


def _argomento(a: Pezzi) -> tuple[Motivo, ...] | None:
    """Ogni elemento di spawn("git", ["clone", x], { shell: true }) finisce nel comando com'e'."""
    return _shell(("programma ", *a)) if not any(isinstance(p, str) and _INTERPRETE.search(p) for p in a) else None


def _tra_virgolette(prima: str) -> bool:
    """Il punto dopo `prima` sta dentro virgolette aperte (regole della shell)."""
    aperta, salta = "", False
    for c in prima:
        if salta:
            salta = False
        elif c == "\\" and aperta != "'":
            salta = True
        elif aperta:
            aperta = "" if c == aperta else aperta
        elif c in "'\"":
            aperta = c
    return bool(aperta)


# --- query
def _sql(a: Pezzi) -> tuple[Motivo, ...] | None:
    def va_bene(d: Dato, i: int):
        motivi = _con_simboli(d, EXTRA_CHARS["sql"])
        if motivi is not None:
            return motivi
        prima = _prima(a, i)
        protetto = next((p.motivi for p in _con(d, "sql")), None)
        if protetto is None or OSCURO in prima or any(prima.count(q) % 2 for q in "'\"`"):
            return None
        return protetto
    return _pezzo_per_pezzo(a, va_bene)


# --- codice e oggetti ricostruiti
def _solo_inerti(a: Pezzi) -> tuple[Motivo, ...] | None:
    return _pezzo_per_pezzo(a, lambda d, i: None)


def _eseguito(a: Pezzi) -> tuple[Motivo, ...] | None:
    """eval(formula): va bene anche una formula controllata nodo per nodo (formule.py), da sola."""
    return _pezzo_per_pezzo(a, lambda d, i: next((p.motivi for p in _con(d, "calcolo")), None) if len(a) == 1 else None)


def _ricostruito(a: Pezzi) -> tuple[Motivo, ...] | None:
    """pickle.loads(dati): va bene anche cio' che il programma ha scritto e firmato."""
    return _pezzo_per_pezzo(a, lambda d, i: next((p.motivi for p in _con(d, "firmato")), None) if len(a) == 1 else None)


def _calcolo(a: Pezzi) -> tuple[Motivo, ...] | None:
    """eval() di soli numeri e segni: senza lettere, quadre e virgolette JavaScript puo' solo fare un conto."""
    if any(isinstance(p, str) and not re.fullmatch(r"""[\s();]*(?:(["'])use strict\1[\s;]*)?(?:return\b)?[\s();]*""", p) for p in a):
        return _solo_inerti(a)
    return _pezzo_per_pezzo(a, lambda d, i: next((p.motivi for p in _con(d, "caratteri") if p.interne and set(p.simboli) <= set("+-*/%(). \t\n\r\f\v")), None))


# --- percorsi
def _percorso(a: Pezzi) -> tuple[Motivo, ...] | None:
    return _pezzo_per_pezzo(a, lambda d, i: _pezzo_di_percorso(a, d, i, cartella=False))


def _cartella(a: Pezzi) -> tuple[Motivo, ...] | None:
    return _pezzo_per_pezzo(a, lambda d, i: _pezzo_di_percorso(a, d, i, cartella=True))


def _pezzo_di_percorso(a: Pezzi, d: Dato, i: int, cartella: bool) -> tuple[Motivo, ...] | None:
    if (p := next(iter(_con(d, "programma")), None)) is not None:
        return p.motivi
    if i == 0:
        ultimo = i + 1 == len(a) and not cartella   # basename("..") e' "..": per un file va bene, per una cartella no
        dentro = next((p.motivi for p in _con(d, "dentro") if ultimo or p.simboli != "file"), None)
        if dentro is not None:
            return dentro
    dopo = a[i + 1] if i + 1 < len(a) else ""
    prosegue = isinstance(dopo, str) and dopo[:1] in ("/", "\\", GIUNTO)
    for p in d.prove:
        puo_salire = p.come == "nome" or (p.come == "caratteri" and "." in p.simboli)
        nome = p.come in ("nome", "nome-pulito") or (p.come == "caratteri" and not set(p.simboli) & set("/\\:"))
        if nome and not (puo_salire and (cartella or prosegue or i == 0)) and not (p.come == "nome-pulito" and i == 0):
            return p.motivi
    return _senza_uscite(a, d, i, cartella or prosegue)


def _senza_uscite(a: Pezzi, d: Dato, i: int, stretto: bool) -> tuple[Motivo, ...] | None:
    """Un testo che non contiene "..", oppure ne' separatori ne' "..": controlli `if "/" in nome: abort(400)`."""
    trovati = _quello_che_manca(d)
    manca = set(trovati)
    motivi = tuple(m for x in trovati.values() for m in x)
    senza_separatori = {"/", "\\"} <= manca and i > 0
    if ".." in manca or "." in manca:
        attaccato = i > 0 and not _prima_e_giunto(a, i)
        return motivi if senza_separatori or attaccato else None
    return motivi if senza_separatori and not stretto else None


def _prima_e_giunto(a: Pezzi, i: int) -> bool:
    p = a[i - 1]
    return not isinstance(p, str) or p.endswith(GIUNTO)


# --- indirizzi
_SITO_FISSO = re.compile(r"(?i)^https?://[^/\s?#@\\\x01]+(?:[/?#]|$)")
_PERCORSO_INTERNO = re.compile(r"^(?:/(?![/\\\x01])[^\x00]|[?#])")


def _indirizzo_con_segni(a: Pezzi) -> str:
    """L'indirizzo con \\x01 dove c'e' un dato che puo' cambiare il sito."""
    out = []
    for i, p in enumerate(a):
        if isinstance(p, str):
            out.append(p.replace(GIUNTO, "/"))
        elif inerte(p) is not None:
            out.append("x")
        elif i and (any(True for _ in _con(p, "barra")) or _dello_stesso_indirizzo(a[i - 1], p)):   # il percorso di un indirizzo con un sito comincia con una barra
            out.append("/" + IGNOTO_QUI)
        else:
            out.append(IGNOTO_QUI)
    return "".join(out)


def _dello_stesso_indirizzo(sito, percorso: Dato) -> bool:
    chi, suo = _di_chi(percorso.chi), _di_chi(sito.chi) if isinstance(sito, Dato) and inerte(sito) is not None else None
    return isinstance(chi, tuple) and isinstance(suo, tuple) and chi[0] == "percorso-di" and suo[0] == "sito-di" and chi[1] == suo[2]


def _primo_fisso(a: Pezzi) -> tuple[Motivo, ...] | None:
    """L'indirizzo comincia con un pezzo che chi sta fuori non sceglie (sito controllato, valore del programma),
    e cio' che segue non puo' allungare il nome del sito."""
    primo = a[0] if a else ""
    if isinstance(primo, str):
        return None
    motivi = next((p.motivi for p in _con(primo, "host", "programma")), None)
    if motivi is None:
        motivi = inerte(primo)
    dopo = a[1] if len(a) > 1 else ""
    if motivi is None or not (dopo == "" or (isinstance(dopo, str) and dopo[:1] in ("/", "?", "#"))):
        return None
    return motivi


def _url(a: Pezzi) -> tuple[Motivo, ...] | None:
    fisso = _primo_fisso(a)
    if fisso is not None:
        return fisso
    motivi = _pezzo_per_pezzo(a, lambda d, i: None)
    if motivi is not None:
        return motivi
    return () if _SITO_FISSO.match(_indirizzo_con_segni(a)) else None


def _redirect(a: Pezzi) -> tuple[Motivo, ...] | None:
    primo = a[0] if a else ""
    if isinstance(primo, Dato) and (p := next(iter(_con(primo, "interno")), None)):   # "/" + "/altro.sito" no
        dopo = a[1] if len(a) > 1 else "?"
        return p.motivi if isinstance(dopo, str) and dopo[:1] in ("?", "#", "&") else None
    if isinstance(primo, str) and _PERCORSO_INTERNO.match(_indirizzo_con_segni(a)):
        return ()
    if isinstance(primo, Dato) and any(True for _ in _con(primo, "programma")) and len(a) == 1:
        return None
    return _url(a)


def _external(a: Pezzi) -> tuple[Motivo, ...] | None:
    """shell.openExternal: con https: si apre il browser, con altri protocolli un programma del computer."""
    if len(a) == 1 and isinstance(a[0], Dato) and (p := next(_con(a[0], "protocollo"), None)):
        return p.motivi
    if a and isinstance(a[0], str) and re.match(r"(?i)https?://", a[0]):
        return ()
    return _external_sito(a)


def _external_sito(a: Pezzi) -> tuple[Motivo, ...] | None:
    """shell.openExternal: solo un sito scritto nel codice con il suo https://, o controllato insieme al protocollo."""
    primo = a[0] if a else ""
    if isinstance(primo, Dato) and (p := next((x for x in _con(primo, "host") if x.simboli == "https"), None)) and len(a) == 1:
        return p.motivi
    motivi = _pezzo_per_pezzo(a, lambda d, i: None)
    if motivi is not None:
        return motivi
    return () if _SITO_FISSO.match(_indirizzo_con_segni(a)) else None


# --- pagine
_ATTR_PERICOLOSI = re.compile(r"^(?:on.*|href|src|srcset|srcdoc|action|formaction|style|data|xlink:href|background|"
                              r"poster|content|ping|manifest)$", re.IGNORECASE)


def _html(a: Pezzi) -> tuple[Motivo, ...] | None:
    def va_bene(d: Dato, i: int):
        prima = _prima(a, i)
        if OSCURO in prima:
            prima = prima.replace(OSCURO, "x")
        if IGNOTO_QUI in prima:
            return None
        dove, attributo, valore = contesto_html(prima)
        if dove == "altro":
            return None
        ammessi = EXTRA_CHARS["html"] - ({":"} if dove == "attributo" else set())
        motivi = _con_simboli(d, ammessi)
        manca = _quello_che_manca(d)
        if dove == "testo":
            protetto = next((p.motivi for p in _con(d, "html", "html-testo", "html-pulito", "percento", "percento-js")), None)
            return (protetto or manca.get("<")) if motivi is None else motivi
        if _ATTR_PERICOLOSI.match(attributo) and not (
                re.match(r"(?i)^(?:href|src|action|poster)$", attributo) and re.match(r"[/?#]|https?://|mailto:", valore)):
            return None
        virgoletta = prima[len(prima) - len(valore) - 1]
        protetto = next((p.motivi for p in _con(d, "html", "percento", *(["percento-js"] if virgoletta == '"' else []))), None)
        return (protetto or manca.get(virgoletta)) if motivi is None else motivi
    return _pezzo_per_pezzo(a, va_bene)


_JINJA = re.compile(r"\{\{.*?\}\}|\{%.*?%\}|\{#.*?#\}", re.DOTALL)


def _modello(a: Pezzi) -> tuple[Motivo, ...] | None:
    """Il testo di un modello Jinja: tutto scritto nel codice, senza `|safe`, e ogni variabile in un punto dove i
    caratteri protetti bastano (non in un href, non in uno script)."""
    if not all(isinstance(p, str) for p in a):
        return None
    testo = "".join(str(p) for p in a)
    if any(re.search(r"\bsafe(?:seq)?\b|autoescape|\bMarkup\b|\bimport\b|\binclude\b|\bextends\b|\bcall\b", x) for x in _JINJA.findall(testo)):
        return None
    pezzi: list[str | Dato] = []
    fine = 0
    for x in _JINJA.finditer(testo):
        pezzi.append(testo[fine:x.start()])
        if x.group().startswith("{{"):
            pezzi.append(Dato(prove=(Prova("html", (Motivo(M_("i caratteri speciali vengono protetti"), "", 0),)),)))
        fine = x.end()
    return () if _html((*pezzi, testo[fine:])) is not None else None


# --- espressioni regolari
def _regex(a: Pezzi) -> tuple[Motivo, ...] | None:
    """`new RegExp("^" + escape(x))`: il dato cerca se stesso. Con un gruppo ripetuto, scritto nel codice, la ricerca puo'
    essere lenta lo stesso: non si dice niente."""
    if re.search(r"\)(?:[*+]|\{\d*,)", "".join(p if isinstance(p, str) else "x" for p in a)):
        return None
    return _pezzo_per_pezzo(a, lambda d, i: _con_simboli(d, EXTRA_CHARS["regex"]) or next((p.motivi for p in _con(d, "regex")), None))


_CONTROLLI: dict[str, Callable[[Pezzi], tuple[Motivo, ...] | None]] = {
    "regex": _regex, "shell": _shell, "code": _eseguito, "deserialization": _ricostruito, "sql": _sql, "path": _percorso,
    "cartella": _cartella, "url": _url, "redirect": _redirect, "html": _html, "external": _external, "external-sito": _external_sito,
    "argomento": _argomento, "modello": _modello, "calcolo": _calcolo,
    "archivio": lambda _: None,   # conta solo il filtro scritto nella chiamata (operazioni.py)
}


# ------------------------------------------------------------------ quello che si scrive nella nota
DAL_MODELLO = M_("il modello e' scritto nel codice e il dato ci passa come variabile: i caratteri speciali vengono protetti")
_TUTTO_SCRITTO = {
    "sql": M_("il testo della query e' scritto tutto nel codice: nessun pezzo arriva da fuori"),
    "shell": M_("il comando e' scritto tutto nel codice: nessun pezzo arriva da fuori"),
    "code": M_("cio' che viene eseguito e' scritto tutto nel codice: nessun pezzo arriva da fuori"),
    "url": M_("l'indirizzo comincia con un sito scritto nel codice: chi sta fuori non sceglie dove si va"),
    "redirect": M_("la destinazione comincia con un percorso o un sito scritto nel codice: chi sta fuori non sceglie "
                   "dove si va"),
}


_SEGNI_INTERNI = re.compile(r"(?<=\w)·\d+")   # x·3: la terza variabile con quel nome (traduci_js.py)


def spiega(tipo: str, motivi: tuple[Motivo, ...], file: str, riga: int) -> Testo | None:
    """Quale controllo e a quale riga, in parole semplici. None: nessun motivo preciso da dire."""
    if not motivi:
        generico = _TUTTO_SCRITTO.get(tipo)
        motivi = (Motivo(generico, file, riga),) if generico else ()
    if not motivi:
        return None
    parti = []
    for m in list(dict.fromkeys(motivi))[:4]:
        cosa = Testo(_SEGNI_INTERNI.sub("", m.testo), _SEGNI_INTERNI.sub("", m.testo.en)) if isinstance(m.testo, Testo) else m.testo
        parti.append(M_("{cosa} (riga {riga})", cosa=cosa, riga=m.riga) if m.file == file else
                     M_("{cosa} ({file}, riga {riga})", cosa=cosa, file=m.file, riga=m.riga))
    return unisci("; ", parti)
