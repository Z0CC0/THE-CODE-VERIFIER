"""Strumento `mql`: gli Expert Advisor MT4/MT5."""

from tcv.models import Severity
from tcv.tools.mql import analizza, argomenti, pulito

MQL5 = '''#include <Trade/Trade.mqh>
CTrade trade;
input double Lot = 0.1;
// trade.Buy(Lot, _Symbol, 0, 0, 0);   commento: non conta
string s = "trade.Sell(1, _Symbol, 0, 0, 0);";
void OnTick()
  {
   if(!trade.Buy(Lot, _Symbol, Ask(), Ask() - 100 * _Point, 0))
      Print(trade.ResultRetcode());
   if(segnale > 0)
      trade.Sell(Lot, _Symbol, Bid(), 0, 0, "senza sl");
   trade.PositionClose(ticket);
   bool ok = trade.PositionModify(ticket, sl, tp);
   Sleep(1000);
   if(SymbolInfoDouble(_Symbol, SYMBOL_BID) == livello) Print("uguali");
  }
bool Buy(double lots) { return true; }
'''

MQL4 = '''#import "user32.dll"
int MessageBoxW(int h, string t, string c, int f);
#import
int start()
  {
   OrderSend(Symbol(), OP_BUY, 0.1, Ask, 3, 0, 0, "x");
   int t = OrderSend(Symbol(), OP_SELL, 0.1, Bid, 3, Bid + 50 * Point, 0, "y", 1234);
   for(int i = 0; i < OrdersTotal(); i++) OrderClose(OrderTicket(), OrderLots(), Bid, 3);
   return 0;
  }
'''


DI_FILE = {"mql-senza-controllo-margine", "mql-livello-stop", "mql-trading-permesso"}  # una per EA, provate a parte


def _regole(rel, testo):
    return sorted((f.rule_id, f.line) for f in analizza(rel, testo) if f.rule_id not in DI_FILE)


def test_mql5_rules():
    trovati = _regole("Experts/ea.mq5", MQL5)
    assert trovati == [("mql-confronto-prezzi", 15), ("mql-esito-ignorato", 11), ("mql-esito-ignorato", 12),
                       ("mql-magic-zero", 2), ("mql-senza-stop-loss", 11), ("mql-sleep-ontick", 14)]


def test_mql4_rules():
    out = [f for f in analizza("ea.mq4", MQL4) if f.rule_id not in DI_FILE]
    trovati = sorted((f.rule_id, f.line) for f in out)
    assert trovati == [("mql-dll", 1), ("mql-esito-ignorato", 6), ("mql-esito-ignorato", 8),
                       ("mql-magic-zero", 6), ("mql-senza-stop-loss", 6)]
    assert {f.severity for f in out if f.rule_id == "mql-senza-stop-loss"} == {Severity.MEDIUM}


def test_comments_strings_and_arguments():
    codice = pulito('a = "x(1,2)"; // b(3)\n/* c(4) */ d(f(1, 2), [3, 4], "5,6")')
    assert "x(1,2)" not in codice and "b(3)" not in codice and "c(4)" not in codice
    assert codice.count("\n") == 1
    args, _ = argomenti(codice, codice.index("d(") + 1)
    assert args[:2] == ["f(1, 2)", "[3, 4]"] and len(args) == 3


def test_utf16_files_are_read(tmp_path):
    from tcv.config import Config
    from tcv.context import build_context
    from tcv.tools.mql import Mql
    (tmp_path / "ea.mq4").write_bytes(MQL4.encode("utf-16"))
    ctx = build_context(tmp_path)
    assert Mql().applicable(ctx)[0]
    findings, detail = Mql().scan(None, ctx, Config(), tmp_path)
    assert detail == "1 file MQL" and any(f.rule_id == "mql-senza-stop-loss" for f in findings)


def test_whole_ea_rules():
    ea = ("#include <Trade/Trade.mqh>\nCTrade trade;\nvoid OnTick() {\n  double sl = Bid - 50*_Point;\n"
          "  while(conta < 3) {\n    trade.Buy(0.1, _Symbol, 0, sl, 0);\n  }\n  trade.SetDeviationInPoints(500);\n}\n")
    regole = {f.rule_id: f.severity for f in analizza("ea.mq5", ea)}
    assert regole["mql-senza-controllo-margine"] is Severity.LOW and regole["mql-livello-stop"] is Severity.INFO
    assert regole["mql-trading-permesso"] is Severity.INFO and regole["mql-ordini-in-ciclo"] is Severity.MEDIUM
    assert regole["mql-slittamento"] is Severity.LOW
    sicuro = ("#include <Trade/Trade.mqh>\nCTrade trade;\nvoid OnTick() {\n"
              "  if(!TerminalInfoInteger(TERMINAL_TRADE_ALLOWED)) return;\n"
              "  double m; if(!OrderCalcMargin(ORDER_TYPE_BUY,_Symbol,0.1,Ask,m)) return;\n"
              "  long lv = SymbolInfoInteger(_Symbol, SYMBOL_TRADE_STOPS_LEVEL); double sl = Bid - lv*_Point;\n"
              "  if(!trade.Buy(0.1, _Symbol, 0, sl, 0)) Print(trade.ResultRetcode());\n}\n")
    assert {f.rule_id for f in analizza("ea.mq5", sicuro)} & (DI_FILE | {"mql-ordini-in-ciclo"}) == set()


def test_python_trading_bots():
    from tcv.tools.trading import analizza as bot
    codice = ("import MetaTrader5 as mt5\nmt5.initialize(login=1, password='segreta123', server='x')\n"  # tcv: ignore[generic-secret] dato finto del collaudo
              "mt5.order_send(richiesta)\nr = mt5.order_send(altra)\n")
    regole = sorted((f.rule_id, f.line, f.severity) for f in bot("bot.py", codice))
    assert regole == [("trading-credenziali", 2, Severity.HIGH), ("trading-esito-ignorato", 3, Severity.MEDIUM),
                      ("trading-retcode", 3, Severity.LOW)]
    assert bot("altro.py", "print('ciao')\n") == []
