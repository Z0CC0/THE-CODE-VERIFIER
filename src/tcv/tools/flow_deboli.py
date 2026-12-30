"""I controlli che ci sono ma non bastano: perche', e come si scrive quello giusto. Li usano `flow` e `flow-js`.

Un controllo debole non rende sicuro il dato, ma chi legge lo vede nel codice e pensa che il risultato sia un falso
allarme: il messaggio deve dire perche' non basta. Quando l'analisi ne incontra uno, il dato si porta dietro una nota
(`Debole`) insieme alle operazioni per cui e' sicuro; se poi arriva a un'operazione pericolosa di quel tipo, la nota
entra nel messaggio.

Le prove di un dato sono un insieme: nomi di operazioni ("sql", "path"...), segni che valgono solo insieme ad altri
(RISOLTO, SOLO_TESTO...) e note `Debole`. `comuni` (due strade che si incontrano) e `unite` (un controllo
dopo l'altro) sono i due modi di metterle insieme.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

from tcv.lingua import M_, Testo

# Segni: da soli non rendono sicuro niente.
RISOLTO = "risolto"            # percorso senza ".." (resolve, realpath, path.resolve): un confronto con la cartella vale
SOLO_TESTO = "solo-testo"      # protetto con l'escape dell'HTML: vale nel testo e fra virgolette, non in uno script
PROTOCOLLO = "protocollo"      # comincia con http: o https:, quindi non con javascript:
IN_JSON = "in-json"            # scritto con json.dumps o JSON.stringify: dentro <script> gli mancano solo < e /
TRA_APICI = "tra-apici"        # le virgolette sono raddoppiate: vale solo fra virgolette
QUOTATO = "quotato"            # shlex.quote mette le sue virgolette: vale solo fuori dalle altre
CON_BARRA = "con-barra"        # comincia con una barra (il percorso di un indirizzo letto con urlsplit)
PUBBLICO = "pubblico"          # il nome, cercato adesso, porta a un indirizzo pubblico: vale solo se non si seguono i rinvii
SENZA_PUNTI = "senza-punti"    # non contiene "..": con un inizio scritto nel codice il percorso resta nella cartella
NON_ASSOLUTO = "non-assoluto"  # non comincia con /: insieme a SENZA_PUNTI il percorso resta nella cartella
UNITO = "unito"                # messo dopo una cartella con path.join, che non lascia vincere un percorso assoluto
CARICATO = "caricato"          # il percorso di un file caricato: il nome lo sceglie il server, cio' che c'e' dentro no
LETTO = "letto"                # letto da un file scelto col dato: chi sceglie il file non ne scrive il contenuto
FORZATO = "forzato"            # il tipo scritto nel codice non e' stato controllato da nessuno sul dato arrivato da fuori
SEGNI = frozenset({FORZATO, RISOLTO, SOLO_TESTO, PROTOCOLLO, IN_JSON, TRA_APICI, QUOTATO, CON_BARRA, PUBBLICO, SENZA_PUNTI, NON_ASSOLUTO,
                   UNITO, CARICATO, LETTO})
# Segni che limitano una protezione: se il dato era gia' sicuro senza di loro, resta sicuro.
_LIMITI = (("html", SOLO_TESTO), ("sql", TRA_APICI), ("shell", QUOTATO))
# Le due meta' del controllo di un redirect verso una pagina del sito: comincia con "/" e non con "//" (che il browser
# legge come un altro sito). Ognuna da sola non basta; insieme valgono come controllo del redirect.
REDIRECT_PARTI = frozenset({"redirect-da-radice", "redirect-non-doppia"})
PERCORSO_PARTI = frozenset({SENZA_PUNTI, NON_ASSOLUTO})


@dataclass(frozen=True)
class Debole:
    """Un controllo che non basta: per quali operazioni, perche', dove si trova. `se_risolto`: basta se il percorso
    era gia' stato risolto prima del confronto (chi chiama lo sa, la funzione che controlla no)."""
    tipi: frozenset
    testo: Testo
    file: str
    riga: int
    se_risolto: bool = False


def comincia(quanti: int) -> str:
    """Il segno di un testo che comincia con `quanti` lettere scritte nel codice (`p.startswith("temi/")`)."""
    return f"comincia:{quanti}"


def resto(prove: frozenset, da: int) -> frozenset:
    """Cio' che un controllo su `p[da:]` dice di p: se quel pezzo resta nella cartella, ci resta anche p, purche' cio'
    che viene prima sia scritto nel codice (`comincia`)."""
    return frozenset({f"resto:{da}"}) if prove & {"path", SENZA_PUNTI} else frozenset()


def _intero(prove: frozenset) -> bool:
    segni = [p for p in prove if isinstance(p, str) and ":" in p]
    if len(segni) < 2:
        return False
    prima, dopo = ([int(p[len(s):]) for p in segni if p.startswith(s)] for s in ("comincia:", "resto:"))
    return bool(prima and dopo) and max(prima) >= min(dopo)


def note(prove: Iterable) -> frozenset:
    return frozenset(p for p in prove if not isinstance(p, str))


def per_chi_chiama(prove: frozenset) -> frozenset:
    """Cio' che il riassunto di una funzione tiene di un dato arrivato in fondo: le note, e se e' passato da path.join
    o dalla lettura di un file."""
    return note(prove) | (prove & {UNITO, LETTO})


def comuni(a: frozenset, b: frozenset) -> frozenset:
    """Cio' che vale su tutte e due le strade; le note restano tutte (spiegano, non proteggono)."""
    if a == b:
        return a
    out = a & b
    di_una = [p for p in a ^ b if not isinstance(p, str)]
    return out | frozenset(di_una) if di_una else out


def _senza_limite(prove: frozenset, tipo: str, segno: str) -> bool:
    return tipo in prove and segno not in prove


def unite(prima: frozenset, nuove: frozenset) -> frozenset:
    """Le prove di un dato dopo un altro controllo o un'altra protezione."""
    if nuove <= prima:
        return prima
    if LETTO in nuove and CARICATO in prima:   # il contenuto del file caricato: tutto da controllare
        return nuove - {LETTO}
    out = prima | nuove
    out -= {segno for tipo, segno in _LIMITI if _senza_limite(prima, tipo, segno) or _senza_limite(nuove, tipo, segno)}
    if RISOLTO in prima and any(isinstance(p, Debole) and p.se_risolto for p in nuove):
        out = frozenset(p for p in out if not (isinstance(p, Debole) and p.se_risolto)) | {"path"}
    if UNITO in nuove and SENZA_PUNTI in prima:   # in quest'ordine: dopo path.join i ".." non si vedono piu'
        out |= {"path"}
    if UNITO in prima:
        out = frozenset(_punti_tardi(p) if p in nuove else p for p in out)
    if REDIRECT_PARTI <= out:
        out |= {"redirect"}
    return out | {"path"} if PERCORSO_PARTI <= out or _intero(out) else out


def _punti_tardi(p: object) -> object:
    """I ".." cercati dopo path.join: la nota dice che e' tardi, non che manca la barra."""
    if isinstance(p, Debole) and p.testo == _PERCHE["solo-punti"][1]:
        return Debole(p.tipi, _PERCHE["punti-tardi"][1], p.file, p.riga)
    return p


def risolto(prove: frozenset) -> frozenset:
    """Le prove dopo resolve(): un confronto fatto prima, sul percorso com'era, non vale piu'."""
    if any(isinstance(p, Debole) and p.se_risolto for p in prove):
        prove = frozenset(Debole(p.tipi, p.testo, p.file, p.riga) if isinstance(p, Debole) and p.se_risolto else p for p in prove)
    return prove | {RISOLTO}


def decodificato(prove: frozenset, file: str, riga: int) -> frozenset:
    """Le prove dopo una decodifica (%2e, base64): cio' che si era controllato era il testo codificato."""
    if not any(isinstance(p, str) and p not in ("nosql", FORZATO) and ":" not in p and (p not in SEGNI or p == SENZA_PUNTI) for p in prove):
        return note(prove)
    return note(prove) | {debole("decodificato-dopo", file, riga)}


SITO = frozenset({"url", "redirect"})
TUTTI_I_TESTI = frozenset({"shell", "code", "template", "sql", "path", "url", "redirect", "html", "regex", "external", "module"})

# nome -> (operazioni, perche' non basta e come si fa)
_PERCHE: dict[str, tuple[frozenset, Testo]] = {
    "prefisso-cartella": (frozenset({"path"}), M_(
        "confronta solo le prime lettere del percorso, e «/dati-altri/x» comincia come «/dati»: la cartella accanto passa. "
        "Mettere il separatore in fondo alla cartella, oppure confrontare le cartelle (Path.is_relative_to in Python, "
        "path.relative in Node)")),
    "non-risolto": (frozenset({"path"}), M_(
        "guarda il percorso prima di togliere i «..»: «/dati/../../etc/passwd» comincia nel modo giusto e poi esce. Prima "
        "si risolve il percorso (Path.resolve, os.path.realpath, path.resolve), poi si confronta quello risolto")),
    "togli-punti": (frozenset({"path"}), M_(
        "toglie «../» una volta sola, e «....//» dopo quel passaggio diventa «../». Non ripulire il percorso: risolverlo e "
        "controllare che resti nella cartella, o tenere solo il nome del file (basename)")),
    "solo-punti": (frozenset({"path"}), M_(
        "cerca solo «..», ma un percorso che comincia con / non ne ha bisogno: unito alla cartella la sostituisce. "
        "Risolvere il percorso e controllare che resti nella cartella")),
    "punti-tardi": (frozenset({"path"}), M_(
        "cerca i «..» dopo path.join, che li ha gia' tolti: il percorso e' uscito dalla cartella e non se ne vede piu' "
        "nessuno. Cercarli prima di path.join, o controllare che il percorso cominci con la cartella e il separatore")),
    "estensione": (frozenset({"path"}), M_(
        "guarda solo come finisce il nome: anche «../../altra-cartella/x.pdf» finisce nel modo giusto. Risolvere il percorso "
        "e controllare che resti nella cartella, o tenere solo il nome del file (basename)")),
    "prefisso-comune": (frozenset({"path"}), M_(
        "commonprefix confronta le lettere e non le cartelle: «/dati-altri» ha lo stesso inizio di «/dati». Usare "
        "os.path.commonpath, o Path.is_relative_to")),
    "prefisso-sito": (SITO | {"external"}, M_(
        "confronta solo l'inizio dell'indirizzo, e «https://sito.it.altro.com» comincia come «https://sito.it». Leggere "
        "l'indirizzo (urlsplit, new URL) e confrontare il nome del sito intero, o almeno finire il prefisso con /")),
    "solo-protocollo": (SITO, M_(
        "dice con quale protocollo comincia l'indirizzo, non a quale sito porta. Leggere l'indirizzo e confrontare il "
        "nome del sito con un elenco")),
    "fine-sito": (SITO | {"external"}, M_(
        "guarda come finisce il nome del sito, e «altrosito.it» finisce come «sito.it». Accettare il nome esatto, oppure la "
        "fine con il punto davanti: «.sito.it»")),
    "contiene-sito": (SITO | {"external"}, M_(
        "cerca il nome del sito in un punto qualsiasi: «https://altro.com/?sito.it» lo contiene e porta altrove. Leggere "
        "l'indirizzo (urlsplit, new URL) e confrontare il nome del sito intero con un elenco")),
    "elenco-vietati": (TUTTI_I_TESTI, M_(
        "vieta alcuni testi e lascia passare tutti gli altri, e quasi sempre c'e' un altro modo di scrivere la stessa cosa. "
        "Fare il contrario: accettare solo cio' che sta in un elenco, o solo lettere e cifre")),
    "siti-vietati": (frozenset({"url"}), M_(
        "vieta alcuni nomi, ma lo stesso computer si raggiunge in altri modi (127.1, [::1], un nome che punta li'). "
        "Accettare solo i siti di un elenco")),
    "indirizzo-ricontattato": (frozenset({"url"}), M_(
        "guarda dove porta il nome adesso, ma la richiesta lo cerca di nuovo e segue i rinvii verso altri siti. Accettare "
        "solo i siti di un elenco, e non seguire i rinvii")),
    "lookup-solo-nomi": (frozenset({"url"}), M_(
        "controlla l'indirizzo nella funzione data a lookup, ma se il sito e' gia' scritto come numero "
        "(http://192.0.2.1/) Node non la chiama. Controllare prima anche il nome del sito, con net.isIP")),
    "doppia-barra": (frozenset({"redirect"}), M_(
        "accetta cio' che comincia con /, ma il browser legge «//altro.com» come un altro sito. Accettare una / sola "
        "all'inizio (non // e non /\\), oppure un elenco di pagine")),
    "piu-righe": (TUTTI_I_TESTI, M_(
        "con l'opzione «m» i segni ^ e $ valgono per ogni riga: basta una riga giusta e le altre passano. Togliere "
        "l'opzione")),
    "punto-libero": (SITO | {"external"}, M_(
        "nell'espressione regolare il punto del nome del sito vale per qualunque carattere: «sitoXit.com» passa. Scrivere "
        "\\. e finire con / o $")),
    "lascia-passare": (TUTTI_I_TESTI, M_(
        "l'espressione regolare lascia passare anche caratteri che qui sono pericolosi. Tenere solo lettere, cifre e i "
        "pochi segni che servono")),
    "non-ancorata": (TUTTI_I_TESTI, M_(
        "l'espressione regolare non copre tutto il testo: basta che un pezzo vada bene e il resto passa. Usare "
        "re.fullmatch, o ^ all'inizio e $ alla fine")),
    "solo-un-pezzo": (TUTTI_I_TESTI, M_(
        "guarda solo un pezzo del testo, ma poi si usa tutto. Usare il pezzo controllato, o controllare il testo intero")),
    "dopo": (TUTTI_I_TESTI | {"deserialization", "nosql", "prototype"}, M_(
        "arriva dopo: a quel punto il dato e' gia' stato usato. Spostarlo prima dell'operazione")),
    "decodificato-dopo": (TUTTI_I_TESTI | {"deserialization"}, M_(
        "guarda il testo ancora codificato: quando poi si decodifica (%2e%2e, base64) ricompare cio' che non doveva "
        "passare. Prima decodificare, poi controllare")),
    "fuori-dalle-virgolette": (frozenset({"sql"}), M_(
        "raddoppia le virgolette, ma nella query il valore non sta fra virgolette: non serve nessuna virgoletta per "
        "aggiungere altro. Passare il valore come parametro")),
    "barra-davanti": (frozenset({"sql", "shell", "code"}), M_(
        "mette una barra rovescia davanti alla virgoletta: se il dato ne contiene gia' una, le due si annullano (e molti "
        "database non la leggono nemmeno). Passare il valore come parametro")),
    "solo-il-primo": (frozenset({"sql", "html", "shell", "path", "template"}), M_(
        "replace senza l'opzione g cambia solo la prima volta che lo trova: le altre restano. Usare replaceAll o "
        "un'espressione con l'opzione g, meglio ancora una funzione fatta per quello")),
    "tolto-un-pezzo": (TUTTI_I_TESTI, M_(
        "toglie un testo una volta sola: scrivendolo dentro se stesso, dopo quel passaggio ricompare. Non ripulire: "
        "accettare solo cio' che sta in un elenco, o usare la protezione adatta")),
    "dentro-virgolette": (frozenset({"shell"}), M_(
        "shlex.quote mette le sue virgolette, ma qui il valore sta gia' fra altre virgolette e le sue diventano testo: "
        "$( ) funziona ancora. Togliere le virgolette attorno, o passare una lista di argomenti senza shell")),
    "html-in-script": (frozenset({"html"}), M_(
        "l'escape dell'HTML protegge il testo della pagina, non cio' che sta dentro uno script, uno stile o un attributo "
        "senza virgolette. Mettere il valore in un attributo data- fra virgolette, o passarlo come JSON con < sostituito")),
    "html-in-indirizzo": (frozenset({"html"}), M_(
        "l'escape dell'HTML non cambia «javascript:...», che dentro un collegamento esegue codice al clic. Accettare solo "
        "indirizzi che cominciano con https:// o con una / sola")),
    "html-in-evento": (frozenset({"html"}), M_(
        "il browser scioglie l'escape dell'HTML prima di eseguire un attributo come onclick: il codice torna quello di "
        "prima. Mettere il valore in un attributo data- e leggerlo dallo script")),
    "json-in-script": (frozenset({"html"}), M_(
        "il JSON non protegge il segno <: un testo con </script> chiude lo script e ne apre un altro. Sostituire < con "
        "\\u003c")),
    "senza-builtins": (frozenset({"code"}), M_(
        "togliere __builtins__ non chiude eval: da un numero qualsiasi si risale alle classi di Python e da li' al resto. "
        "Usare ast.literal_eval, o leggere la formula con ast e accettare solo i nodi che servono")),
    "vm-non-chiude": (frozenset({"code"}), M_(
        "il modulo vm di Node non e' un recinto: da un oggetto qualsiasi si risale al programma. Leggere la formula con "
        "una libreria apposta, o accettare solo cifre e operatori")),
    "lunghezza": (frozenset({"regex"}), M_(
        "limita quanto e' lunga l'espressione, ma ne bastano sei caratteri, come (a+)+, per bloccare il programma. "
        "Cercare il testo cosi' com'e' (re.escape), o usare un motore a tempo lineare come re2")),
    "nome-di-classe": (frozenset({"deserialization"}), M_(
        "find_class lascia passare un modulo intero, e nel modulo ci sono funzioni che eseguono codice (builtins.eval, "
        "os.system). Confrontare la coppia (modulo, nome) con un elenco breve, o usare JSON")),
    "testo-del-codice": (frozenset({"deserialization"}), M_(
        "cerca un testo nel dato prima che venga letto, ma lo stesso testo si puo' scrivere in un altro modo (\\u005f in "
        "JSON). Usare un formato che non esegue codice: JSON.parse, json.loads, yaml.safe_load")),
    "risposta-ignorata": (TUTTI_I_TESTI, M_(
        "risponde si' o no, ma qui nessuno guarda la risposta: il codice va avanti lo stesso. Metterlo in un if e fermarsi "
        "quando dice di no")),
    "solo-un-ramo": (TUTTI_I_TESTI, M_(
        "vale solo dentro il suo if: per le altre strade il dato arriva lo stesso all'operazione. Fermarsi (return, "
        "raise, throw) quando il controllo non passa")),
    "tipo-dichiarato": (TUTTI_I_TESTI | {"nosql"}, M_(
        "il tipo scritto nel codice vale solo mentre si scrive: quando il programma gira nessuno lo controlla, e dalla "
        "richiesta puo' arrivare qualunque cosa. Convertire (Number, String) o controllare con uno schema")),
}
_PROTEGGE = {
    "html": M_("una pagina HTML"), "shell": M_("un comando di shell"), "sql": M_("una query SQL"),
    "path": M_("un percorso, togliendo le cartelle"), "url": M_("un pezzo di indirizzo"), "regex": M_("un'espressione regolare"),
}


def debole(nome: str, file: str, riga: int, se_risolto: bool = False) -> Debole:
    tipi, testo = _PERCHE[nome]
    return Debole(tipi, testo, file, riga, se_risolto)


def protezione(funzione: str, vale: Iterable[str], file: str, riga: int) -> frozenset:
    """Le prove di una funzione che protegge per un tipo di operazione, con la nota per tutte le altre."""
    vale = frozenset(vale)
    per = next((k for k in ("html", "shell", "sql", "regex", "url", "path") if k in vale), None)
    if per is None:
        return vale
    testo = M_("{funzione} protegge {cosa}: qui serve un'altra protezione, perche' contano altri caratteri",
               funzione=funzione, cosa=_PROTEGGE[per])
    return vale | {Debole(TUTTI_I_TESTI - vale, testo, file, riga)}


def racconto(dove: tuple[str, str, int], origine, passi: Iterable, prove: Iterable, perche: Testo) -> tuple[Testo, list]:
    """Il messaggio di un risultato e il suo percorso: da dove entra il dato (`origine`), dove passa, dove viene usato."""
    tipo, file, riga = dove
    testo = messaggio(M_("Dati esterni ({cosa}) {perche}", cosa=origine.what, perche=perche), tipo, prove, file)
    return testo, [(origine.path, origine.line, M_("entra: {cosa}", cosa=origine.what)), *passi, (file, riga, M_("usati qui"))]


def messaggio(base: Testo, tipo: str, prove: Iterable, file: str) -> Testo:
    """Il messaggio del risultato, con il controllo che c'e' e non basta: al massimo due, e uno solo per riga (il piu'
    preciso, cioe' il primo nell'ordine di _PERCHE)."""
    ordine = {testo: i for i, (_, testo) in enumerate(_PERCHE.values())}
    righe: dict[tuple, Debole] = {}
    testi: set[Testo] = set()
    for d in sorted((p for p in prove if isinstance(p, Debole) and tipo in p.tipi),
                    key=lambda d: (d.file != file, d.file, d.riga, ordine.get(d.testo, -1), str(d.testo))):
        if d.testo not in testi and (d.file, d.riga) not in righe:
            righe[(d.file, d.riga)] = d
            testi.add(d.testo)
    for d in list(righe.values())[:2]:
        dove = M_("riga {riga}", riga=d.riga) if d.file == file else M_("{file}, riga {riga}", file=d.file, riga=d.riga)
        base = M_("{messaggio}. Il controllo che c'e' ({dove}) non basta: {perche}", messaggio=base, dove=dove, perche=d.testo)
    return base


# ------------------------------------------------------------------ inizi di indirizzo e di percorso
_SITO_INTERO = re.compile(r"(?i)(?:https?|wss?)://[^/\s?#]+[/?#]")
_SITO_APERTO = re.compile(r"(?i)(?:https?|wss?)://[^/\s?#]+$")
_PROTOCOLLO = re.compile(r"(?i)(?:https?|wss?):(?://?)?$")


def inizio(prefisso: str, file: str, riga: int) -> frozenset | None:
    """Cosa prova `x.startswith(prefisso)` di un indirizzo; None se il prefisso non parla di indirizzi."""
    if _SITO_INTERO.match(prefisso):
        return frozenset({"url", "redirect", "external", PROTOCOLLO})
    if _SITO_APERTO.match(prefisso):
        return frozenset({PROTOCOLLO, debole("prefisso-sito", file, riga)})
    if _PROTOCOLLO.match(prefisso):
        return frozenset({"external", PROTOCOLLO, debole("solo-protocollo", file, riga)})
    return None


def fine(testo: str | None, file: str, riga: int) -> frozenset:
    """Cosa prova `sito.endswith(testo)`: il punto davanti fa la differenza."""
    if testo is not None and not testo.startswith("."):
        return frozenset({debole("fine-sito", file, riga)})
    return SITO | {"external"}


def sito_in_espressione(modello: str, file: str, riga: int) -> frozenset | None:
    """Un'espressione regolare che comincia con ^https://sito: fissa il sito solo se il nome e' chiuso (da / o $) e i
    punti sono protetti. None se non parla di un sito."""
    m = re.match(r"(?i)^(?:\\A|\^)\(?(?:\?:)?https?\??(?:\|https?)?\)?:(?:\\?/){2}(?P<resto>.*)$", modello, re.DOTALL)
    if not m:
        return None
    resto = m.group("resto")
    if not resto:
        return frozenset({"external", PROTOCOLLO, debole("solo-protocollo", file, riga)})
    chiuso = re.match(r"(?P<sito>(?:\\\.|[\w-]|\.|\((?:\?:)?(?:\\\.|[\w|.*+?-])+\)[?*]?|\[[\w\\.-]+\][+*]\??)+)(?P<dopo>.?.?.?.?)", resto, re.DOTALL)
    if not chiuso:
        return frozenset({"external", PROTOCOLLO})
    sito, dopo = chiuso.group("sito"), chiuso.group("dopo")
    if re.search(r"(?<!\\)\.(?![*+])", re.sub(r"\[[^\]]*\]", "", sito)):
        return frozenset({"external", PROTOCOLLO, debole("punto-libero", file, riga)})
    if not re.search(r"\w\\\.\w|localhost", sito):    # https://[^/]+/: un sito qualunque
        return frozenset({"external", PROTOCOLLO, debole("solo-protocollo", file, riga)})
    if re.match(r"\\?/|\$|\\[Zz]|\((?:\?:)?(?:\\?/|\$|:)|\[/|\[\\/", dopo):
        return frozenset({"url", "redirect", "external", PROTOCOLLO})
    return frozenset({"external", PROTOCOLLO, debole("prefisso-sito", file, riga)})
