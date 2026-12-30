"""Il percorso dei dati di un risultato, spiegato a parole.

Gli strumenti che seguono i dati (flow, Opengrep con --dataflow-traces, psalm) mettono nel risultato
la `trace`: i passi `[percorso, riga, testo]` dal punto in cui un dato esterno entra nel programma a
quello in cui fa danno. Qui la si trasforma in una frase in italiano semplice, senza AI:

    L'input arriva da una richiesta web (request.args) in src/app.py alla riga 10, passa a carica()
    alla riga 12, passa a esegui() in src/db.py alla riga 30 e finisce nel testo di una query SQL
    alla riga 41.

La frase e' pensata per le note del risultato (report, revisione, `findings.read`).
"""

from __future__ import annotations

import re

from tcv.lingua import inglese

# Dove finiscono i dati, dal tipo della regola di flow (external-to-<tipo>).
DESTINAZIONI = {
    "shell": "in un comando di sistema",
    "code": "in codice che viene eseguito",
    "deserialization": "in una lettura di dati che puo' eseguire codice (deserializzazione)",
    "sql": "nel testo di una query SQL",
    "path": "nel percorso di un file",
    "url": "nell'indirizzo che il programma contatta",
    "template": "nel testo di un modello che il server esegue",
    "regex": "in un'espressione regolare",
    "nosql": "nel filtro di una query a MongoDB",
}
# In inglese. La trace salvata e' in italiano (qui si traducono le origini piu' comuni); quella gia' in inglese
# (lingua.percorso_di, con trace_en) si riconosce dalle sue parole: "comes in:", "passed to", "returned by", "used here".
DESTINAZIONI_EN = {
    "shell": "in a system command",
    "code": "in code that gets executed",
    "deserialization": "in a data read that can execute code (deserialization)",
    "sql": "in the text of an SQL query",
    "path": "in the path of a file",
    "url": "in the address the program contacts",
    "template": "in the text of a template that the server runs",
    "regex": "in a regular expression",
    "nosql": "in the filter of a MongoDB query",
}
_ORIGINI_EN = (
    (r"^richiesta web\b", "a web request"),
    (r"^parametro '([^']*)' della richiesta web", r"the parameter '\1' of a web request"),
    (r"^risposta di rete\b", "a network response"),
    (r"^messaggio ricevuto dal socket\b", "a message received from the socket"),
    (r"^messaggio ricevuto\b", "a received message"),
    (r"^messaggio di Discord\b", "a Discord message"),
    (r"^messaggio dalla finestra sul canale\b", "a message from the window on channel"),
    (r"^messaggio dalla finestra\b", "a message from the window"),
    (r"^messaggio da un'altra finestra\b", "a message from another window"),
    (r"^variabile d'ambiente\b", "an environment variable"),
    (r"^argomenti del comando\b", "the command-line arguments"),
    (r"^testo in ingresso\b", "the input text"),
    (r"^testo scritto dall'utente\b", "text typed by the user"),
    (r"^dati ricevuti dalla rete\b", "data received from the network"),
    (r"^input\b", "an input"),
)
MAX_PASSI_INTERMEDI = 4   # oltre: i primi due, l'ultimo e quanti ne mancano
MAX_CODICE = 60           # caratteri di codice citati per passo


def _passi(trace) -> list[tuple[str, int | None, str]]:
    out = []
    for passo in trace or []:
        if not isinstance(passo, (list, tuple)) or len(passo) < 3:
            continue
        percorso, riga, testo = passo[0], passo[1], passo[2]
        try:
            riga = int(riga) if riga not in (None, "") else None
        except (TypeError, ValueError):
            riga = None
        out.append((str(percorso or "").replace("\\", "/"), riga, " ".join(str(testo or "").split())))
    return out


def _codice(testo: str) -> str:
    testo = testo.replace("`", "'")
    return f"`{testo[:MAX_CODICE].rstrip()}{'…' if len(testo) > MAX_CODICE else ''}`"


def _dove(percorso: str, riga: int | None, file_prima: str | None) -> str:
    """«in src/app.py alla riga 10», solo «alla riga 10» se il file e' quello del passo prima."""
    if percorso and percorso != file_prima:
        return f"in {percorso}" + (f" alla riga {riga}" if riga else "")
    return f"alla riga {riga}" if riga else "nello stesso file"


def _origine(testo: str) -> str:
    """Da dove arriva il dato: il testo di flow («entra: richiesta web (...)») o il codice del primo passo."""
    m = re.match(r"^entra:\s*(.+)$", testo)
    if m:
        cosa = m.group(1)
        articolo = "un" if re.match(r"^(?:parametro|messaggio|input)\b", cosa) else \
            ("una" if re.match(r"^(?:richiesta|risposta|variabile)\b", cosa) else "")
        return f"da {articolo} {cosa}".replace("  ", " ") if articolo else f"da {cosa}"
    return f"da {_codice(testo)}" if testo else "da fuori"


def _intermedio(testo: str, dove: str) -> str:
    m = re.match(r"^passa a (.+)$", testo)
    if m:
        return f"passa a {m.group(1)} {dove}"
    m = re.match(r"^restituito da (.+)$", testo)
    if m:
        return f"torna indietro da {m.group(1)} {dove}"
    return f"passa da {_codice(testo)} {dove}" if testo else f"passa {dove}"


def _dove_en(percorso: str, riga: int | None, file_prima: str | None) -> str:
    if percorso and percorso != file_prima:
        return f"in {percorso}" + (f" at line {riga}" if riga else "")
    return f"at line {riga}" if riga else "in the same file"


def _origine_en(testo: str) -> str:
    m = re.match(r"^(?:entra|comes in):\s*(.+)$", testo)
    if m:
        cosa = m.group(1)
        for modello, inglese_ in _ORIGINI_EN:
            nuovo, n = re.subn(modello, inglese_, cosa, count=1)
            if n:
                return f"from {nuovo}"
        return f"from {cosa}"
    return f"from {_codice(testo)}" if testo else "from outside"


def _intermedio_en(testo: str, dove: str) -> str:
    m = re.match(r"^(?:passa a|passed to) (.+)$", testo)
    if m:
        return f"goes to {m.group(1)} {dove}"
    m = re.match(r"^(?:restituito da|returned by) (.+)$", testo)
    if m:
        return f"comes back from {m.group(1)} {dove}"
    return f"goes through {_codice(testo)} {dove}" if testo else f"goes on {dove}"


def _spiega_en(passi, regola: str | None) -> str:
    (p0, r0, t0), (pf, rf, tf) = passi[0], passi[-1]
    parti = [f"The input comes {_origine_en(t0)} {_dove_en(p0, r0, None)}"]
    file_prima: str | None = p0
    mezzo = passi[1:-1]
    saltati = 0
    if len(mezzo) > MAX_PASSI_INTERMEDI:
        saltati = len(mezzo) - 3
        mezzo = [*mezzo[:2], *mezzo[-1:]]
    for i, (p, r, t) in enumerate(mezzo):
        if saltati and i == 2:
            parti.append(f"takes {saltati} more steps")
            file_prima = None
        parti.append(_intermedio_en(t, _dove_en(p, r, file_prima)))
        file_prima = p or file_prima
    tipo = (regola or "").rsplit("external-to-", 1)[-1] if regola and "external-to-" in regola else ""
    destinazione = DESTINAZIONI_EN.get(tipo)
    if destinazione is None:
        destinazione = "at the reported spot" if not tf or tf in ("usati qui", "used here") else f"in {_codice(tf)}"
    fine = f"ends up {destinazione} {_dove_en(pf, rf, file_prima)}"
    return (", ".join(parti) + f" and {fine}.").replace(" ,", ",")


def spiega(trace, regola: str | None = None, en: bool | None = None) -> str | None:
    """La frase che racconta il percorso (in inglese con `en`, di serie nella lingua in uso); None se la trace ha
    meno di due passi."""
    passi = _passi(trace)
    if len(passi) < 2:
        return None
    if inglese() if en is None else en:
        return _spiega_en(passi, regola)
    (p0, r0, t0), (pf, rf, tf) = passi[0], passi[-1]
    parti = [f"L'input arriva {_origine(t0)} {_dove(p0, r0, None)}"]
    file_prima: str | None = p0
    mezzo = passi[1:-1]
    saltati = 0
    if len(mezzo) > MAX_PASSI_INTERMEDI:
        saltati = len(mezzo) - 3
        mezzo = [*mezzo[:2], *mezzo[-1:]]
    for i, (p, r, t) in enumerate(mezzo):
        if saltati and i == 2:
            parti.append(f"fa altri {saltati} passaggi")
            file_prima = None  # dopo un salto il file va ripetuto
        parti.append(_intermedio(t, _dove(p, r, file_prima)))
        file_prima = p or file_prima
    tipo = (regola or "").rsplit("external-to-", 1)[-1] if regola and "external-to-" in regola else ""
    destinazione = DESTINAZIONI.get(tipo)
    if destinazione is None:
        destinazione = "nel punto segnalato" if not tf or tf == "usati qui" else f"in {_codice(tf)}"
    fine = f"finisce {destinazione} {_dove(pf, rf, file_prima)}"
    return (", ".join(parti) + f" e {fine}.").replace(" ,", ",")


# Quando il percorso e' su un risultato di un altro strumento (bandit, Opengrep, uniti a quello di flow), la
# destinazione si legge dal CWE.
_DAL_CWE = {"CWE-78": "shell", "CWE-77": "shell", "CWE-94": "code", "CWE-95": "code", "CWE-502": "deserialization",
            "CWE-89": "sql", "CWE-22": "path", "CWE-23": "path", "CWE-73": "path", "CWE-918": "url",
            "CWE-1336": "template", "CWE-1333": "regex", "CWE-943": "nosql"}


def spiega_risultato(risultato: dict, en: bool | None = None) -> str | None:
    """La frase per un risultato del report (dizionario con `trace`, `rule_id` e `cwe`)."""
    regola = str(risultato.get("rule_id") or "")
    if "external-to-" not in regola:
        tipo = next((_DAL_CWE[c] for c in risultato.get("cwe") or [] if c in _DAL_CWE), None)
        if tipo:
            regola = f"external-to-{tipo}"
    return spiega(risultato.get("trace"), regola or None, en)
