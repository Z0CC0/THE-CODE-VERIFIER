"""Strumento interno `mql`: gli Expert Advisor di MetaTrader 4 e 5 (.mq4, .mq5, .mqh).

Nessuno strumento pubblico analizza MQL, e sono i programmi che muovono soldi veri. Le
regole guardano solo cio' che costa denaro o fa sparire un errore:

- mql-esito-ignorato: un ordine (OrderSend, OrderClose, OrderModify, trade.Buy/Sell,
  PositionClose/Modify...) il cui esito non si guarda: se il broker lo rifiuta, l'EA non lo sa
  (medium; low per le modifiche, OrderModify e PositionModify: se rifiutate l'ordine resta com'era);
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
from tcv.lingua import M_, N_, tr

ESTENSIONI = (".mq4", ".mq5", ".mqh")

# funzioni di trading -> posizione dello stop loss tra gli argomenti (None = non apre posizioni)
MQL4 = {"OrderSend": 5, "OrderClose": None, "OrderModify": None, "OrderDelete": None, "OrderCloseBy": None}
CTRADE = {"Buy": 3, "Sell": 3, "PositionOpen": 4, "BuyLimit": 3, "SellLimit": 3, "BuyStop": 3, "SellStop": 3,
          "OrderOpen": 5, "PositionClose": None, "PositionClosePartial": None, "PositionModify": None,
          "OrderModify": None, "OrderDelete": None, "PositionCloseBy": None}
APRONO = {k for k, v in {**MQL4, **CTRADE}.items() if v is not None}
MODIFICANO = {"OrderModify", "PositionModify"}  # cambiano stop loss e take profit di un ordine che c'e' gia'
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


def _non_di_trading(codice: str, m: re.Match) -> bool:
    """La chiamata trovata non e' una funzione di trading di MetaTrader."""
    oggetto, nome = m.group(1), m.group(2)
    if oggetto is None and nome not in MQL4 and nome != "OrderSend":
        return True  # Buy(...) senza oggetto: una funzione dell'EA, non di CTrade
    if oggetto is not None and nome in MQL4 and nome not in CTRADE:
        return True
    return bool(re.search(r"\b(bool|int|double|void|ulong|long)\s+$", codice[:m.start()]))  # la definizione


def _chiamata_di_trading(codice: str, m: re.Match, mql5: bool, f) -> None:
    oggetto, nome = m.group(1), m.group(2)
    args, fine = argomenti(codice, m.end() - 1)
    chi = f"{oggetto}.{nome}" if oggetto else nome
    if _esito_ignorato(codice, m.start(), fine) and nome in MODIFICANO:
        f("mql-esito-ignorato", M_("{chi}(...): l'esito non si guarda; se il broker rifiuta la modifica, l'ordine resta "
                                   "com'era (stesso stop loss e take profit) e l'EA non lo sa; un trailing di solito "
                                   "riprova al tick dopo: controllare il risultato (e ResultRetcode()/GetLastError())",
                                   chi=chi), m.start(), Severity.LOW)
    elif _esito_ignorato(codice, m.start(), fine):
        f("mql-esito-ignorato", M_("{chi}(...): l'esito non si guarda; se il broker rifiuta l'ordine (prezzo "
                                   "cambiato, margine, mercato chiuso) l'EA non lo sa: controllare il risultato "
                                   "(e ResultRetcode()/GetLastError())", chi=chi), m.start(), Severity.MEDIUM)
    mql4_nudo = nome == "OrderSend" and oggetto is None
    pos_sl = (MQL4 if oggetto is None else CTRADE).get(nome)
    if nome in APRONO and pos_sl is not None and not (mql4_nudo and mql5):
        sl = args[pos_sl] if len(args) > pos_sl else "0"
        if _ZERO.match(sl):
            f("mql-senza-stop-loss", M_("{chi}(...) apre una posizione con stop loss 0: puo' perdere senza limite "
                                        "finche' qualcos'altro (un trailing, una modifica) non lo mette", chi=chi),
              m.start(), Severity.MEDIUM)
    if mql4_nudo and not mql5:
        magic = args[8] if len(args) > 8 else "0"
        if _ZERO.match(magic):
            f("mql-magic-zero", M_("OrderSend senza magic number: l'EA non distingue i suoi ordini da quelli "
                                   "aperti a mano o da altri EA"), m.start(), Severity.LOW)


def _ctrade_senza_magic(codice: str, mql5: bool, f) -> None:
    if mql5 and re.search(r"\bCTrade\b", codice) and "SetExpertMagicNumber" not in codice \
            and re.search(r"\.\s*(Buy|Sell|PositionOpen|OrderOpen)\s*\(", codice):
        trovato = re.search(r"\bCTrade\b", codice)
        pos = trovato.start() if trovato else 0
        f("mql-magic-zero", M_("CTrade senza SetExpertMagicNumber: le posizioni hanno magic 0 e l'EA non le "
                               "distingue da quelle aperte a mano o da altri EA"), pos, Severity.LOW)


def _sleep_in_ontick(codice: str, f) -> None:
    corpo = _corpo(codice, "OnTick")
    if corpo:
        for m in re.finditer(r"\bSleep\s*\(", codice[corpo[0]:corpo[1]]):
            f("mql-sleep-ontick", M_("Sleep() dentro OnTick: l'EA si ferma e i tick che arrivano intanto si perdono"),
              corpo[0] + m.start(), Severity.LOW)


def analizza(rel: str, testo: str) -> list[Finding]:
    codice = pulito(testo)
    mql5 = rel.lower().endswith(".mq5") or "CTrade" in codice
    out: list[Finding] = []

    def f(regola, msg, pos, sev, cat=Category.BUG):
        out.append(Finding(tool="mql", rule_id=regola, message=msg, severity=sev, category=cat, path=rel,
                           line=_riga(codice, pos)))

    for m in _CHIAMATA.finditer(codice):
        if not _non_di_trading(codice, m):
            _chiamata_di_trading(codice, m, mql5, f)
    _ctrade_senza_magic(codice, mql5, f)
    _sleep_in_ontick(codice, f)
    for m in _CONFRONTO.finditer(codice):
        f("mql-confronto-prezzi", M_("== o != tra prezzi (double): due prezzi «uguali» possono differire di poco; "
                                     "confrontare con una tolleranza (es. MathAbs(a-b) < _Point/2) o con "
                                     "NormalizeDouble"), m.start(), Severity.LOW)
    out += _regole_di_file(codice, rel, f)
    for m in re.finditer(r"#import\s+\"([^\"]+\.dll)\"", testo, re.I):
        f("mql-dll", M_("#import di {dll}: l'EA esegue codice nativo fuori da MetaTrader (serve «Allow DLL "
                        "imports»): fidarsi solo di DLL di cui si ha il sorgente", dll=m.group(1)), m.start(),
          Severity.LOW, Category.SECURITY)
    return out


_APRE = re.compile(r"(?:\.\s*(?:Buy|Sell|PositionOpen|OrderOpen|BuyLimit|SellLimit|BuyStop|SellStop)|\bOrderSend)\s*\(")
_MARGINE = re.compile(r"OrderCalcMargin|AccountFreeMargin|ACCOUNT_MARGIN_FREE|ACCOUNT_FREEMARGIN|CheckMoneyForTrade"
                      r"|FreeMarginCheck|MarginCheck|AccountFreeMarginCheck|CheckVolumeValue")
_STOP = re.compile(r"SYMBOL_TRADE_STOPS_LEVEL|MODE_STOPLEVEL|StopsLevel|SYMBOL_TRADE_FREEZE_LEVEL")
_PERMESSO = re.compile(r"IsTradeAllowed|TERMINAL_TRADE_ALLOWED|MQL_TRADE_ALLOWED|ACCOUNT_TRADE_ALLOWED|IsTradeContextBusy"
                       r"|ACCOUNT_TRADE_EXPERT")


def _blocchi(codice: str, parola: str) -> list[tuple[int, int]]:
    """Dove stanno i corpi dei cicli `parola(...) { ... }`."""
    out = []
    for m in re.finditer(rf"\b{parola}\s*\(", codice):
        _, fine = argomenti(codice, m.end() - 1)
        graffa = re.match(r"\s*\{", codice[fine:])
        if not graffa:
            continue
        inizio = fine + graffa.end() - 1
        livello = 0
        for j in range(inizio, len(codice)):
            livello += {"{": 1, "}": -1}.get(codice[j], 0)
            if livello == 0:
                out.append((inizio, j))
                break
    return out


def _regole_di_file(codice: str, rel: str, f) -> list:
    """Regole che guardano l'EA intero: si segnalano una volta, al primo ordine che apre una posizione."""
    primo = _APRE.search(codice)
    if not primo:
        return []
    pos = primo.start()
    if not _MARGINE.search(codice):
        f("mql-senza-controllo-margine", M_("l'EA apre posizioni senza controllare il margine libero "
                                            "(OrderCalcMargin / AccountFreeMarginCheck): con un lotto troppo grande "
                                            "il broker rifiuta, o peggio lo accetta e una perdita porta alla "
                                            "chiusura forzata"), pos, Severity.LOW)
    if not _STOP.search(codice) and re.search(r"(?:sl|stop|tp|take)\w*\s*=", codice, re.I):
        f("mql-livello-stop", M_("stop loss e take profit senza confronto con il livello minimo del broker "
                                 "(SYMBOL_TRADE_STOPS_LEVEL): se sono troppo vicini al prezzo l'ordine viene "
                                 "rifiutato"), pos, Severity.INFO)
    if not _PERMESSO.search(codice):
        f("mql-trading-permesso", M_("l'EA non controlla che il trading sia permesso (TERMINAL_TRADE_ALLOWED / "
                                     "IsTradeAllowed): con il trading automatico spento gli ordini falliscono uno "
                                     "dopo l'altro"), pos, Severity.INFO)
    for m in re.finditer(r"\bOrderSend\s*\(", codice):
        args, _ = argomenti(codice, m.end() - 1)
        if len(args) > 4 and re.fullmatch(r"\d+", args[4].strip()) and int(args[4]) > 100:
            f("mql-slittamento", M_("slittamento di {punti} punti: l'ordine passa anche a un prezzo molto lontano "
                                    "da quello voluto", punti=args[4].strip()), m.start(), Severity.LOW)
    for m in re.finditer(r"SetDeviationInPoints\s*\(\s*(\d+)\s*\)", codice):
        if int(m.group(1)) > 100:
            f("mql-slittamento", M_("deviazione di {punti} punti: l'ordine passa anche a un prezzo molto lontano "
                                    "da quello voluto", punti=m.group(1)), m.start(), Severity.LOW)
    for inizio, fine in _blocchi(codice, "while"):
        corpo = codice[inizio:fine]
        a = _APRE.search(corpo)
        if a and not re.search(r"\b(?:break|return)\b", corpo):
            f("mql-ordini-in-ciclo", M_("un ordine che apre posizioni dentro un while senza break: se la condizione "
                                        "non cambia l'EA apre una posizione dopo l'altra"), inizio + a.start(),
              Severity.MEDIUM)
    return []


class Mql(Tool):
    name = "mql"
    description = N_("Interno: Expert Advisor MT4/MT5: ordini senza controllo dell'esito, senza stop loss o magic number")
    builtin = True
    cacheable = True

    def applicable(self, ctx: ProjectContext):
        return any(f.lower().endswith(ESTENSIONI) for f in ctx.files), tr("nessun file MQL (.mq4, .mq5, .mqh)")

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
        return out, tr("{n} file MQL", n=len(file))
