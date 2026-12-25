"""Strumento interno `trading`: i bot di trading in Python (MetaTrader5, ccxt, Alpaca, Binance, IB, OANDA).

- un ordine il cui esito non si guarda: se il broker lo rifiuta il bot non lo sa;
- `mt5.order_send` senza nessun controllo di `retcode` nel file;
- credenziali del broker scritte nel codice (password di `mt5.login`/`initialize`, `apiKey`/`secret` di ccxt);
"""

from __future__ import annotations

import re
from pathlib import Path

from tcv.config import Config
from tcv.context import ProjectContext
from tcv.models import Category, Finding, Severity
from tcv.tools.base import Tool
from tcv.lingua import M_, N_, tr

_LIBRERIE = re.compile(r"^\s*(?:import|from)\s+(?:MetaTrader5|ccxt|alpaca|alpaca_trade_api|binance|ib_insync|"
                       r"oandapyV20|pybit|kucoin|krakenex)\b", re.M)
_ORDINE = re.compile(r"^(?P<ind>[ \t]*)(?:await\s+)?(?P<chiamata>[\w.]+\.(?:order_send|create_order|create_market_buy_order"
                     r"|create_market_sell_order|create_limit_buy_order|create_limit_sell_order|submit_order|new_order"
                     r"|order_market_buy|order_market_sell|order_limit_buy|order_limit_sell|placeOrder|place_order"
                     r"|order_create))\s*\(", re.M)
_CREDENZIALI = re.compile(
    r"\b(?:mt5|MetaTrader5)\.(?:login|initialize)\([^)]*\bpassword\s*=\s*(?P<a>['\"])[^'\"]{3,}(?P=a)"
    r"|['\"](?:apiKey|secret|api_secret|password)['\"]\s*:\s*(?P<b>['\"])[^'\"]{6,}(?P=b)", re.S)


def analizza(rel: str, testo: str) -> list[Finding]:
    if not _LIBRERIE.search(testo):
        return []
    out = []

    def f(regola, msg, pos, sev, cat=Category.BUG, cwe=None):
        out.append(Finding(tool="trading", rule_id=regola, message=msg, severity=sev, category=cat, path=rel,
                           line=testo.count("\n", 0, pos) + 1, cwe=list(cwe or [])))

    for m in _ORDINE.finditer(testo):
        f("trading-esito-ignorato", M_("{chiamata}(...): l'esito non si guarda; se il broker rifiuta l'ordine (prezzo, "
                                       "margine, mercato chiuso) il bot non lo sa", chiamata=m.group('chiamata')),
          m.start("chiamata"), Severity.MEDIUM)
    if re.search(r"\.order_send\s*\(", testo) and "retcode" not in testo:
        pos = re.search(r"\.order_send\s*\(", testo).start()  # type: ignore[union-attr]
        f("trading-retcode", M_("order_send senza nessun controllo di result.retcode (TRADE_RETCODE_DONE) nel file: "
                                "un ordine rifiutato sembra eseguito"), pos, Severity.LOW)
    for m in _CREDENZIALI.finditer(testo):
        f("trading-credenziali", M_("credenziali del broker scritte nel codice: chi ha il file accede al conto; "
                                    "leggerle da una variabile d'ambiente o da un file escluso da git"),
          m.start(), Severity.HIGH, Category.SECRET, ["CWE-798"])
    return out


class Trading(Tool):
    name = "trading"
    description = N_("Interno: bot di trading in Python, ordini senza controllo dell'esito, credenziali del broker")
    builtin = True
    cacheable = True

    def applicable(self, ctx: ProjectContext):
        return any(f.endswith(".py") for f in ctx.files), tr("nessun file Python")

    def relevant(self, ctx: ProjectContext) -> bool:
        return ctx.touches([f for f in ctx.files if f.endswith(".py")])

    def scan(self, exe, ctx: ProjectContext, cfg: Config, workdir: Path):
        out: list[Finding] = []
        letti = 0
        for rel in [f for f in ctx.scan_files if f.endswith(".py")]:
            try:
                testo = (ctx.root / rel).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if _LIBRERIE.search(testo):
                letti += 1
                out += analizza(rel, testo)
        return out, tr("{n} file con librerie di trading", n=letti)
