"""Cosa vale per un testo, in Python e in JavaScript: cosa prova il suo inizio, cosa cambia una sostituzione, e se una
protezione vale ancora nel punto in cui il pezzo finisce (fra virgolette, in uno script, in un indirizzo).
"""

from __future__ import annotations

import re

from tcv.tools.flow_base import contesto_html, fra_virgolette
from tcv.tools.flow_deboli import (
    CON_BARRA,
    IN_JSON,
    NON_ASSOLUTO,
    PROTOCOLLO,
    PUBBLICO,
    QUOTATO,
    SENZA_PUNTI,
    SITO,
    SOLO_TESTO,
    TRA_APICI,
    Debole,
    comincia,
    debole,
    inizio,
)

NIENTE: frozenset = frozenset()
ATTRIBUTI_INDIRIZZO = {"href", "src", "action", "formaction", "xlink:href", "data", "poster"}


def in_fila(pezzi: list, file: str, riga: int, altre: frozenset = NIENTE) -> tuple[str, list, bool | str | None]:
    """Un testo fatto di pezzi in fila, testi scritti nel codice e dati: il testo coi dati al posto di ` x `, i dati con
    cio' che vale nel punto in cui finisce ognuno, e se il sito dell'indirizzo non viene da fuori."""
    prima = ""
    dati: list = []
    fermo: bool | str | None = None
    for p in pezzi:
        if isinstance(p, str):
            prima += p
            continue
        p = p.plain()
        if fermo is None:
            fermo = sito_fermo(prima, bool(p.labels))
        elif fermo == "forse":
            fermo = prima.split(" x ")[-1][:1] in tuple("/?#:") or all(CON_BARRA in c for c, _ in p.labels.values())
        dati.append(p.prove(lambda c, prima=prima: messo(c, prima, file, riga) | altre) if p.labels else p)
        prima += " x "
    return prima, dati, fermo


def prova_inizio(testo: str, di_sito: bool, file: str, riga: int) -> tuple[frozenset, frozenset]:
    """Cosa prova `x.startswith(testo)` quando e' vero e quando e' falso."""
    if di_sito:
        return frozenset({debole("prefisso-sito", file, riga)}), frozenset({debole("siti-vietati", file, riga)})
    da_indirizzo = inizio(testo, file, riga)
    if da_indirizzo is not None:
        return da_indirizzo, frozenset({debole("elenco-vietati", file, riga)})
    if testo in ("/", "\\"):
        return frozenset({"redirect-da-radice", "url", debole("doppia-barra", file, riga)}), frozenset({NON_ASSOLUTO})
    if testo == "//":
        return NIENTE, frozenset({"redirect-non-doppia"})
    if testo.startswith("/") and testo[1] not in "/\\":
        nota = debole("non-risolto", file, riga, se_risolto=True) if testo.endswith("/") else debole("prefisso-cartella", file, riga)
        return frozenset({"redirect", "url", nota}), NIENTE
    if testo.startswith(".."):
        return NIENTE, frozenset({debole("solo-punti", file, riga)})
    if testo.isdigit() or testo in (".", "-", "#", "?", "@"):
        return NIENTE, NIENTE
    relativo = {NON_ASSOLUTO, comincia(len(testo))} if re.match(r"\w[^:\\]*$", testo) and ".." not in testo else NIENTE
    return frozenset({debole("solo-un-pezzo", file, riga)}) | relativo, NIENTE


def sostituito(via: str | None, nuovo: str | None, file: str, riga: int) -> frozenset:
    """Cosa prova `x.replace(via, nuovo)`: spesso niente, e il messaggio dice perche'."""
    if not via or nuovo is None or via in nuovo and nuovo != via * 2:
        return frozenset({debole("barra-davanti", file, riga)}) if via and nuovo == "\\" + via else frozenset()
    if via == "'" and nuovo == "''" or via == '"' and nuovo == '""':
        return frozenset({"sql", TRA_APICI})
    if via == ".." and "." not in nuovo:
        return frozenset({SENZA_PUNTI, debole("solo-punti", file, riga)})
    if via in ("../", "..\\"):
        return frozenset({debole("togli-punti", file, riga)})
    if via == "/" and "/" not in nuovo:
        return frozenset({"path"})
    if via == "<":
        return frozenset({"html", SOLO_TESTO})
    if len(via) > 1 and nuovo == "" and not via.isspace():
        return frozenset({debole("tolto-un-pezzo", file, riga)})
    return frozenset({debole("elenco-vietati", file, riga)}) if via in tuple(";&|$`<>\"'") else frozenset()


def messo(prove: frozenset, prima: str, file: str, riga: int) -> frozenset:
    """Le prove di un dato messo dopo il testo `prima`: alcune protezioni valgono solo in certi punti."""
    if SOLO_TESTO in prove and "html" in prove and "<" in prima:
        prove = _messo_in_pagina(prove, prima, file, riga)
    elif IN_JSON in prove and "html" not in prove and re.search(r"(?is)<script\b(?!.*</script)", prima):
        prove |= {debole("json-in-script", file, riga)}
    if TRA_APICI in prove and "sql" in prove and not fra_virgolette(prima):
        prove = (prove - {"sql", "shell"}) | {debole("fuori-dalle-virgolette", file, riga)}
    if QUOTATO in prove and "shell" in prove and fra_virgolette(prima):
        prove = (prove - {"shell"}) | {debole("dentro-virgolette", file, riga)}
    if SENZA_PUNTI in prove and prima.rstrip().endswith(("/", "\\")):
        prove |= {"path"}
    return prove

def _messo_in_pagina(prove: frozenset, prima: str, file: str, riga: int) -> frozenset:
    dove, attributo, valore = contesto_html(prima)
    attributo = attributo.lower()
    if dove == "altro" and IN_JSON in prove and re.search(r"(?is)<script\b(?!.*</script)", prima):
        return prove      # JSON con < sostituito: dentro lo script e' un valore e non ne esce
    if dove == "altro":
        return (prove - {"html"}) | {debole("html-in-script", file, riga)}
    if dove == "attributo" and attributo.startswith("on"):
        return (prove - {"html"}) | {debole("html-in-evento", file, riga)}
    if attributo in ATTRIBUTI_INDIRIZZO and not valore.strip() and not prove & {PROTOCOLLO, CON_BARRA, "url", "redirect"}:
        return (prove - {"html"}) | {debole("html-in-indirizzo", file, riga)}
    return prove


def sito_fermo(prima: str, dati: bool) -> bool | str | None:
    """L'indirizzo composto ha il sito scritto nel codice (True), oppure un sito che non viene da fuori e che finisce
    li' ("forse": lo dice il pezzo dopo), oppure no (None: si guarda ancora, False: il sito viene da fuori)."""
    if re.match(r"(?i)https?://[^/\s]+[/?#]", prima) or re.match(r"/[^/\\\s]|[?#]", prima):
        return True
    if re.fullmatch(r"(?i)(?:https?://)?", prima.strip()):
        return False if dati else "forse"
    return False


def dalla_parte(che: str, prove: frozenset, file: str) -> frozenset:
    """Cosa si sa dell'indirizzo intero da un controllo su un suo pezzo."""
    deboli = frozenset(p for p in prove if isinstance(p, Debole))
    if che == "host":
        return deboli | (SITO | {"external"} if "url" in prove else NIENTE) | (prove & {PUBBLICO})
    if che == "ip":
        return deboli | (SITO | {"external"} if "url" in prove else prove & {PUBBLICO})
    if che == "schema" and "url" in prove:
        return frozenset({PROTOCOLLO})
    return deboli if che == "indirizzo" else NIENTE
