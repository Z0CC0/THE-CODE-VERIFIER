"""Rust: le riscritture che clippy propone gia', tenute solo se tolgono parecchie righe.

Clippy gira una volta sola, quella di sempre: qui si leggono i cambi che suggerisce nella sua uscita e si applicano al
testo del file per contare le righe vere. Sono scelti i lint che cambiano la forma del codice (un ciclo a mano che e' un
`find`, un `match` che e' un `?`), non quelli di gusto: `match` contro `if let` con l'`else`, `map_or_else`, rami di un
`match` uniti in una riga lunghissima, letti sui progetti veri, risparmiano righe solo perche' stringono il testo.
"""

from __future__ import annotations

import re
import tomllib

from tcv.lingua import M_, Testo
from tcv.semplificazioni.base import CHECK, LIMITE, RISPARMIO, SAFE, Proposta, numero_righe

# Spento di default in clippy: acceso da TCV solo per questo, e se non toglie abbastanza righe non se ne parla.
LINT_IN_PIU = ("clippy::manual_let_else",)
ARGOMENTI = [a for lint in LINT_IN_PIU for a in ("-W", lint)]
REGOLA = "clippy-rewrite"

SPIEGAZIONI: dict[str, Testo] = {
    "clippy::manual_let_else": M_("prende il valore o esce: `let ... else` lo dice senza il `match`"),
    "clippy::question_mark": M_("se manca il valore esce con lo stesso errore: e' cio' che fa `?`"),
    "clippy::manual_find": M_("il ciclo restituisce il primo che va bene: e' `find`"),
    "clippy::manual_map": M_("cambia il valore se c'e' e lascia None se manca: e' `map`"),
    "clippy::manual_filter": M_("tiene il valore solo se passa la prova: e' `filter`"),
    "clippy::manual_unwrap_or": M_("il valore, o uno fisso se manca: e' `unwrap_or`"),
    "clippy::manual_unwrap_or_default": M_("il valore, o quello di partenza del tipo se manca: e' `unwrap_or_default`"),
    "clippy::manual_ok_err": M_("butta via l'errore e tiene il valore: e' `ok()`"),
    "clippy::manual_retain": M_("ricostruisce la raccolta senza alcuni elementi: e' `retain`"),
    "clippy::manual_memcpy": M_("copia gli elementi uno per uno: e' `copy_from_slice`"),
    "clippy::match_like_matches_macro": M_("risponde solo vero o falso: e' `matches!`"),
    "clippy::needless_bool": M_("restituisce vero o falso secondo la condizione: basta la condizione"),
    "clippy::derivable_impls": M_("questo `Default` e' quello che scrive il compilatore: basta `#[derive(Default)]`"),
    "clippy::while_let_loop": M_("il `loop` esce quando il valore manca: e' `while let`"),
    "clippy::map_entry": M_("cerca la chiave e poi la inserisce: e' `entry`"),
}

_SEGNAPOSTO = re.compile(r"<\w+>\s*\w+\s*=|\{\s*\.\.\s*[;}]|/\*\s*\.\.\.")  # «..» al posto del codice vero
_COMMENTO = re.compile(r"^\s*//.*$|(?<=[;,{})\s])//\s.*$", re.M)


def limite_rustfmt(testo: str | None) -> int:
    """La lunghezza delle righe scelta in rustfmt.toml, se no quella comune."""
    try:
        n = tomllib.loads(testo or "").get("max_width")
    except tomllib.TOMLDecodeError:
        n = None
    return n if isinstance(n, int) and 40 <= n <= 400 else LIMITE


def proposta(messaggio: dict, righe: list[str], limite: int = LIMITE, minimo: int = RISPARMIO) -> Proposta | None:
    """Il cambio suggerito da clippy in un suo messaggio, sulle righe del file; None se non c'e', se e' solo uno schema
    da completare, se non toglie almeno `minimo` righe o se si legge peggio."""
    lint = str((messaggio.get("code") or {}).get("code") or "")
    pezzi = _pezzi(messaggio) if lint in SPIEGAZIONI else []
    if not pezzi or any(p["line_end"] > len(righe) for p in pezzi):
        return None
    inizio, fine = min(p["line_start"] for p in pezzi), max(p["line_end"] for p in pezzi)
    nuove = _applicati(righe[inizio - 1:fine], pezzi, inizio)
    prima = "\n".join(righe[inizio - 1:fine])
    dopo = "\n".join([*_commenti_persi(prima, nuove), *nuove])
    risparmio = fine - inizio + 1 - numero_righe(dopo)
    if risparmio < minimo or _SEGNAPOSTO.search(dopo):
        return None
    if max(map(len, nuove)) > max(limite, *map(len, righe[inizio - 1:fine])):
        return None
    sicura = all(p.get("suggestion_applicability") == "MachineApplicable" for p in pezzi)
    rischio = None if sicura else M_("clippy non garantisce che il cambio vada bene cosi' com'e': rileggerlo e compilare")
    return Proposta(REGOLA, inizio, fine, prima, dopo, risparmio,
                    M_("{spiegazione} (clippy {lint})", spiegazione=SPIEGAZIONI[lint], lint=lint.removeprefix("clippy::")),
                    SAFE if sicura else CHECK, rischio)


def _pezzi(messaggio: dict) -> list[dict]:
    """I cambi del primo suggerimento: righe e colonne da 1, tutti nello stesso file."""
    for figlio in messaggio.get("children") or []:
        pezzi = [s for s in figlio.get("spans") or [] if s.get("suggested_replacement") is not None]
        if pezzi:
            return pezzi if len({s.get("file_name") for s in pezzi}) == 1 else []
    return []


def _applicati(righe: list[str], pezzi: list[dict], inizio: int) -> list[str]:
    """Le righe con i cambi al loro posto, dall'ultimo al primo. Clippy lascia il rientro di prima: si raddrizza."""
    out = list(righe)
    for p in sorted(pezzi, key=lambda p: (p["line_start"], p["column_start"]), reverse=True):
        a, b = p["line_start"] - inizio, p["line_end"] - inizio
        testo = out[a][:p["column_start"] - 1] + p["suggested_replacement"] + out[b][p["column_end"] - 1:]
        out[a:b + 1] = _raddrizzate(testo.split("\n"))
    while len(out) > 1 and not out[-1].strip():
        out.pop()
    return [r.rstrip() for r in out]


def _rientro(riga: str) -> int:
    return len(riga) - len(riga.lstrip(" "))


def _raddrizzate(righe: list[str]) -> list[str]:
    """La riga che chiude torna sotto quella che apre, e quelle in mezzo la seguono."""
    di_troppo = _rientro(righe[-1]) - _rientro(righe[0])
    if len(righe) < 2 or di_troppo <= 0 or not righe[-1].lstrip().startswith(("}", ")")):
        return righe
    return [righe[0], *(r[min(di_troppo, _rientro(r)):] for r in righe[1:])]


def _commenti_persi(prima: str, nuove: list[str]) -> list[str]:
    """I commenti del pezzo che clippy non ha riportato: vanno sopra."""
    dopo = "\n".join(nuove)
    spazi = " " * _rientro(nuove[0])
    return [spazi + c.strip() for c in _COMMENTO.findall(prima) if c.strip() not in dopo]
