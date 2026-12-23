"""Strumento interno `mql`: gli Expert Advisor di MetaTrader 4 e 5 (.mq4, .mq5, .mqh).

Nessuno strumento pubblico analizza MQL, e sono i programmi che muovono soldi veri. Le
regole guardano solo cio' che costa denaro o fa sparire un errore:

- mql-esito-ignorato: un ordine (OrderSend, OrderClose, OrderModify, trade.Buy/Sell,
  PositionClose/Modify...) il cui esito non si guarda: se il broker lo rifiuta, l'EA non lo sa;
- mql-senza-stop-loss: un ordine aperto con stop loss 0 (o senza): la posizione puo' perdere
  senza limite, almeno finche' qualcos'altro non lo mette;
- mql-magic-zero: ordini senza magic number (MQL4) o CTrade senza SetExpertMagicNumber (MQL5):
  l'EA non distingue le sue posizioni da quelle aperte a mano o da altri EA;
- mql-sleep-ontick: Sleep() dentro OnTick: blocca l'EA e fa perdere i tick;
- mql-confronto-prezzi: == o != tra prezzi (double): due prezzi uguali possono differire di 1e-10;
- mql-dll: #import di una DLL: l'EA esegue codice nativo fuori da MetaTrader.

Il codice si legge senza commenti e senza testi tra virgolette, cosi' una parola dentro
una stringa non conta. Niente si esegue.
"""

from __future__ import annotations

import re
from pathlib import Path

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.tools.base import Tool

ESTENSIONI = (".mq4", ".mq5", ".mqh")

# funzioni di trading -> posizione dello stop loss tra gli argomenti (None = non apre posizioni)
MQL4 = {"OrderSend": 5, "OrderClose": None, "OrderModify": None, "OrderDelete": None, "OrderCloseBy": None}
CTRADE = {"Buy": 3, "Sell": 3, "PositionOpen": 4, "BuyLimit": 3, "SellLimit": 3, "BuyStop": 3, "SellStop": 3,
          "OrderOpen": 5, "PositionClose": None, "PositionClosePartial": None, "PositionModify": None,
          "OrderModify": None, "OrderDelete": None, "PositionCloseBy": None}
APRONO = {k for k, v in {**MQL4, **CTRADE}.items() if v is not None}
_CHIAMATA = re.compile(r"(?:\b([A-Za-z_]\w*)\s*(?:\.|->)\s*)?\b(" + "|".join(sorted(set(MQL4) | set(CTRADE))) + r")\s*\(")
_ZERO = re.compile(r"^\(?\s*0+(\.0*)?\s*\)?$")
_PREZZO = r"(?:\bAsk\b|\bBid\b|\b(?:Close|Open|High|Low)\s*\[[^\]]*\]|SymbolInfoDouble\s*\([^)]*\)|\.(?:Ask|Bid)\s*\(\s*\))"
_CONFRONTO = re.compile(rf"{_PREZZO}\s*(?:==|!=)|(?:==|!=)\s*{_PREZZO}")


def pulito(testo: str) -> str:
    """Il codice senza commenti e senza testi tra virgolette (sostituiti da spazi: righe e colonne restano)."""
    out, i, n = [], 0, len(testo)
    while i < n:
        c = testo[i]
        if testo.startswith("//", i):
            j = testo.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif testo.startswith("/*", i):
            j = testo.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append("".join(ch if ch == "\n" else " " for ch in testo[i:j]))
            i = j
        elif c in "\"'":
            j = i + 1
            while j < n and testo[j] != c and testo[j] != "\n":
                j += 2 if testo[j] == "\\" else 1
            j = min(j + 1, n)
            out.append(c + " " * max(j - i - 2, 0) + (c if j - i >= 2 else ""))
            i = j
        else:
            out.append(c)
            i += 1
    return "".join(out)


def argomenti(codice: str, aperta: int) -> tuple[list[str], int]:
    """Gli argomenti di una chiamata (la parentesi aperta e' in `aperta`) e la posizione dopo la chiusa."""
    livello, inizio = 0, aperta + 1
    args: list[str] = []
    for j in range(aperta, len(codice)):
        ch = codice[j]
        if ch in "([{":
            livello += 1
        elif ch in ")]}":
            livello -= 1
            if livello == 0:
                ultimo = codice[inizio:j].strip()
                if ultimo or args:
                    args.append(ultimo)
                return args, j + 1
        elif ch == "," and livello == 1:
            args.append(codice[inizio:j].strip())
            inizio = j + 1
    return args, len(codice)


def _riga(codice: str, pos: int) -> int:
    return codice.count("\n", 0, pos) + 1


def _esito_ignorato(codice: str, inizio: int, fine: int) -> bool:
    """La chiamata e' un'istruzione da sola: prima un inizio di istruzione, dopo il punto e virgola."""
    if not re.match(r"\s*;", codice[fine:]):
        return False
    prima = codice[:inizio].rstrip()
    if not prima or prima[-1] in ";{}":
        return True
    if prima.endswith("else"):
        return True
    if prima[-1] == ")":  # if(...) trade.Buy(...);  for(...) OrderClose(...);
        livello, j = 0, len(prima) - 1
        while j >= 0:
            if prima[j] == ")":
                livello += 1
            elif prima[j] == "(":
                livello -= 1
                if livello == 0:
                    break
            j -= 1
        return bool(re.search(r"\b(if|for|while)\s*$", prima[:j]))
    return False


def _corpo(codice: str, nome: str) -> tuple[int, int] | None:
    """Dove sta il corpo della funzione `nome` (OnTick): dalla graffa aperta alla chiusa."""
    m = re.search(rf"\b{nome}\s*\([^)]*\)\s*\{{", codice)
    if not m:
        return None
    livello = 0
    for j in range(m.end() - 1, len(codice)):
        if codice[j] == "{":
            livello += 1
        elif codice[j] == "}":
            livello -= 1
            if livello == 0:
                return m.end(), j
    return m.end(), len(codice)


def analizza(rel: str, testo: str) -> list[Finding]:
    codice = pulito(testo)
    mql5 = rel.lower().endswith(".mq5") or "CTrade" in codice
    out: list[Finding] = []

    def f(regola, msg, pos, sev, cat=Category.BUG):
        out.append(Finding(tool="mql", rule_id=regola, message=msg, severity=sev, category=cat, path=rel,
                           line=_riga(codice, pos)))

    for m in _CHIAMATA.finditer(codice):
        oggetto, nome = m.group(1), m.group(2)
        if oggetto is None and nome not in MQL4 and nome != "OrderSend":
            continue  # Buy(...) senza oggetto: una funzione dell'EA, non di CTrade
        if oggetto is not None and nome in MQL4 and nome not in CTRADE:
            continue
        if re.search(r"\b(bool|int|double|void|ulong|long)\s+$", codice[:m.start()]):
            continue  # la definizione di una funzione con quel nome
        args, fine = argomenti(codice, m.end() - 1)
        chi = f"{oggetto}.{nome}" if oggetto else nome
        if _esito_ignorato(codice, m.start(), fine):
            f("mql-esito-ignorato", f"{chi}(...): l'esito non si guarda; se il broker rifiuta l'ordine "
              "(prezzo cambiato, margine, mercato chiuso) l'EA non lo sa: controllare il risultato "
              "(e ResultRetcode()/GetLastError())", m.start(), Severity.MEDIUM)
        pos_sl = (MQL4 if oggetto is None else CTRADE).get(nome)
        if nome in APRONO and pos_sl is not None and not (nome == "OrderSend" and oggetto is None and mql5):
            sl = args[pos_sl] if len(args) > pos_sl else "0"
            if _ZERO.match(sl):
                f("mql-senza-stop-loss", f"{chi}(...) apre una posizione con stop loss 0: puo' perdere senza "
                  "limite finche' qualcos'altro (un trailing, una modifica) non lo mette", m.start(), Severity.MEDIUM)
        if nome == "OrderSend" and oggetto is None and not mql5:
            magic = args[8] if len(args) > 8 else "0"
            if _ZERO.match(magic):
                f("mql-magic-zero", "OrderSend senza magic number: l'EA non distingue i suoi ordini da quelli "
                  "aperti a mano o da altri EA", m.start(), Severity.LOW)
    if mql5 and re.search(r"\bCTrade\b", codice) and "SetExpertMagicNumber" not in codice \
            and re.search(r"\.\s*(Buy|Sell|PositionOpen|OrderOpen)\s*\(", codice):
        trovato = re.search(r"\bCTrade\b", codice)
        pos = trovato.start() if trovato else 0
        f("mql-magic-zero", "CTrade senza SetExpertMagicNumber: le posizioni hanno magic 0 e l'EA non le "
          "distingue da quelle aperte a mano o da altri EA", pos, Severity.LOW)
    corpo = _corpo(codice, "OnTick")
    if corpo:
        for m in re.finditer(r"\bSleep\s*\(", codice[corpo[0]:corpo[1]]):
            f("mql-sleep-ontick", "Sleep() dentro OnTick: l'EA si ferma e i tick che arrivano intanto si perdono",
              corpo[0] + m.start(), Severity.LOW)
    for m in _CONFRONTO.finditer(codice):
        f("mql-confronto-prezzi", "== o != tra prezzi (double): due prezzi «uguali» possono differire di poco; "
          "confrontare con una tolleranza (es. MathAbs(a-b) < _Point/2) o con NormalizeDouble",
          m.start(), Severity.LOW)
    for m in re.finditer(r"#import\s+\"([^\"]+\.dll)\"", testo, re.I):
        f("mql-dll", f"#import di {m.group(1)}: l'EA esegue codice nativo fuori da MetaTrader (serve "
          "«Allow DLL imports»): fidarsi solo di DLL di cui si ha il sorgente", m.start(), Severity.LOW,
          Category.SECURITY)
    return out


class Mql(Tool):
    name = "mql"
    description = "Interno: Expert Advisor MT4/MT5: ordini senza controllo dell'esito, senza stop loss o magic number"
    builtin = True
    cacheable = True

    def applicable(self, ctx: ProjectContext):
        return any(f.lower().endswith(ESTENSIONI) for f in ctx.files), "nessun file MQL (.mq4, .mq5, .mqh)"

    def relevant(self, ctx: ProjectContext) -> bool:
        return ctx.touches([f for f in ctx.files if f.lower().endswith(ESTENSIONI)])

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        out: list[Finding] = []
        file = [f for f in ctx.scan_files if f.lower().endswith(ESTENSIONI)]
        for rel in file:
            try:
                raw = (ctx.root / rel).read_bytes()
            except OSError:
                continue
            testo = raw.decode("utf-16") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode("utf-8", "replace")
            out += analizza(rel, testo)
        return out, f"{len(file)} file MQL"
