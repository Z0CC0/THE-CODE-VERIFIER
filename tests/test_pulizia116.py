"""Pulizia della 1.1.6 (punti 88-91 della lista): i comportamenti fissati prima di toccare il codice.

- 90: lo scrittore PDF spezza le parole lunghissime in una passata sola; le righe e il PDF dei testi normali sono
  quelli di prima (impronte prese sul codice vecchio).
- 91: le query SQL che Claude scrive in `tcv chiedi` hanno un tetto di tempo e di righe; la connessione resta di
  sola lettura.
"""

import base64
import hashlib
import json
import random
import time
import zlib
from datetime import UTC, datetime
from pathlib import Path

import pytest

from tcv import chiedi, esporta, leggi, pdf
from tcv.comandi import carica


# ------------------------------------------------------------------ 90: PDF, parole lunghissime
def _casi_a_capo() -> list[tuple]:
    """Testi a caso (parole corte, lunghe, accenti, caratteri fuori da WinAnsi, a capo) e casi scelti: la prima parola
    piu' larga della prima riga, la prima riga di larghezza diversa, righe strettissime."""
    rnd = random.Random(116)
    alfabeto = "abcdefghijklmnopqrstuvwxyzàèéìòù ABCDEFGHIJ0123456789/\\:._-→日本\t()"
    casi = []
    for _ in range(600):
        k = rnd.choice([1, 5, 20, 80, 300, 2000])
        testo = "".join(rnd.choice(alfabeto) if rnd.random() > 0.15 else rnd.choice(" \n") for _ in range(k))
        if rnd.random() < 0.2:
            testo += " " + "x" * rnd.choice([50, 150, 400, 1200]) + " fine"
        casi.append((testo, rnd.choice(["F1", "F2", "F3"]), rnd.choice([7.5, 8, 9, 9.5, 11, 17]),
                     rnd.choice([30.0, 100.0, 300.0, 499.28, 525.28]), rnd.choice([None, 50.0, 400.0])))
    for prima in (None, 20.0, 60.0, 400.0, 1.0):
        for testo in ("x" * 300 + " a b c dd ee ff gg hh ii jj kk ll mm nn oo pp qq rr ss tt uu vv ww",
                      "W" * 97 + " " + "i" * 400 + " fine\n" + "m" * 250 + " dopo",
                      "a" * 2, "ab", "W", "", "   ", "x" * 50 + " " + "y" * 51, "é→日" * 80 + " ok"):
            for font in ("F1", "F2", "F3"):
                for corpo, larghezza in ((9.5, 100.0), (7.5, 30.0), (17, 499.28), (8, 3.0)):
                    casi.append((testo, font, corpo, larghezza, prima))
    return casi


def test_a_capo_uguale_a_prima():
    h = hashlib.sha1(usedforsecurity=False)
    for caso in _casi_a_capo():
        h.update(repr(pdf.a_capo(*caso)).encode())
    assert h.hexdigest()[:16] == "e95f521ce3247b6e"


class _Adesso:
    @staticmethod
    def now(tz=None):
        return datetime(2026, 12, 26, 12, 0, 0, tzinfo=UTC)


def test_pdf_di_un_report_uguale_a_prima(monkeypatch):
    monkeypatch.setattr(pdf, "datetime", _Adesso)
    lungo = "src/" + "cartella_molto_lunga/" * 40 + "file.py"
    blocchi = [
        ("titolo", "THE CODE VERIFIER — report di prova"),
        ("sezione", "Riassunto"),
        ("coppie", [("Progetto", "prova"), ("Percorso", lungo), ("Sicurezza", "72/100")]),
        ("testo", "Un paragrafo normale con parole normali, accenti (perché, città) e una freccia →. " * 6),
        ("nota", "https://example.com/" + "a" * 500),
        ("gravita", "high", "Gravi"),
        ("risultato", "high", "bandit/B608  " + lungo + ":3",
         ["Possibile SQL injection: la query e' costruita con dei dati esterni.",
          "  query = 'select * from t where id = ' + richiesta.args['id']" + " " * 3 + "x" * 300,
          "id 0123456789abcdef · id lungo"]),
        ("voce", "una voce con un testo lungo " * 20),
        ("progetto", "Secondo progetto"),
        ("forte", "Testo in grassetto " + "Z" * 900),
    ]
    dati = esporta.pdf_da_blocchi(blocchi, "Report", "piede")
    assert hashlib.sha1(dati, usedforsecurity=False).hexdigest()[:16] == "998338c9698fe3d0"


def test_parola_lunghissima_in_tempo_lineare():
    """Prima una parola di 200 000 caratteri chiedeva circa 1,5 s (ogni pezzo ricopiava e rimisurava il resto)."""
    parola = "a/" * 100_000
    inizio = time.perf_counter()
    righe = pdf.a_capo(parola, "F1", 9.5, 500.0)
    doc = pdf.Pdf("prova")
    doc.testo(parola)
    dati = doc.bytes()
    durata = time.perf_counter() - inizio
    assert len(righe) == 1588 and b"".join(righe) == parola.encode() and dati.startswith(b"%PDF-")
    assert durata < 1.0, f"{durata:.2f} s"


# ------------------------------------------------------------------ 91: tcv chiedi, query con tetti
def _risultato(fp: str, riga: int) -> dict:
    return {"tool": "bandit", "rule_id": "B608", "message": "query costruita a mano", "severity": "high",
            "category": "security", "path": f"src/f{riga % 7}.py", "line": riga, "cwe": [], "confidence": None,
            "status": "active", "notes": [], "also_reported_by": [], "original_severity": None, "package": None,
            "fixed_in": None, "aliases": [], "snippet": [], "trace": [], "fingerprint": fp, "baseline": None,
            "review": None}


@pytest.fixture
def dati_chiedi(tmp_path):
    (tmp_path / "tcv-report").mkdir()
    (tmp_path / "tcv-report" / "report.json").write_text(json.dumps({
        "schema": 1, "root": str(tmp_path), "started": "2026-12-26T10:00:00+00:00", "version": "1.1.5",
        "scores": {"security": 60, "quality": 90}, "tools": [{"name": "bandit", "state": "ok"}],
        "findings": [_risultato(f"{i:020d}", i) for i in range(1, 31)]}), encoding="utf-8")
    yield chiedi.Dati(carica(tmp_path))
    leggi.apri(Path("."))  # la connessione del modulo non resta sul progetto finto


LENTA = "with recursive c(x) as (select 1 union all select x + 1 from c) select count(*) as n from c"
TANTE = "with recursive c(x) as (select 1 union all select x + 1 from c limit 20000) select x from c"


def test_chiedi_query_lenta_fermata(dati_chiedi, monkeypatch):
    monkeypatch.setattr(chiedi, "MAX_SECONDI_SQL", 0.3)
    inizio = time.monotonic()
    testo, errore = chiedi.esegui_strumento(dati_chiedi, "sql", {"query": LENTA})
    assert time.monotonic() - inizio < 5
    assert errore and json.loads(testo) == {"errore": "la query ha superato il tempo massimo di 0.3 s ed e' stata "
                                                      "fermata: restringerla (where, limit) o dividerla in domande "
                                                      "piu' piccole"}
    # la connessione resta usabile, senza il tetto della query di prima
    assert chiedi.sql(dati_chiedi, {"query": "select count(*) as n from risultati"})["dati"] == [{"n": 30}]
    assert leggi.sql("select count(*) as n from risultati") == [{"n": 30}]


def test_chiedi_query_con_troppe_righe(dati_chiedi, monkeypatch):
    monkeypatch.setattr(chiedi, "MAX_RIGHE_SQL", 1000)
    out = chiedi.sql(dati_chiedi, {"query": TANTE})
    assert out["righe"] == 1000 and out["mostrate"] == chiedi.MAX_RIGHE and out["troncata"] is True
    assert out["dati"][0] == {"x": 1} and out["dati"][-1] == {"x": chiedi.MAX_RIGHE}
    assert out["nota"].startswith("la query restituisce piu' di 1000 righe: lette e contate solo le prime 1000")
    pochi = chiedi.sql(dati_chiedi, {"query": "select id from risultati"})
    assert pochi["righe"] == 30 and pochi["mostrate"] == 30 and "troncata" not in pochi and "nota" not in pochi


def test_chiedi_tetti_predefiniti():
    assert chiedi.MAX_SECONDI_SQL == 5.0 and chiedi.MAX_RIGHE_SQL == 5_000


def test_sql_con_tetti_in_inglese(dati_chiedi, monkeypatch):
    from tcv import lingua
    lingua.imposta("en")
    with pytest.raises(leggi.QueryTroppoLunga, match="went over the time limit of 0.2 s"):
        leggi.sql_con_tetti(LENTA, 10, 0.2)
    monkeypatch.setattr(chiedi, "MAX_RIGHE_SQL", 10)
    assert chiedi.sql(dati_chiedi, {"query": TANTE})["nota"].startswith("the query returns more than 10 rows")


@pytest.mark.parametrize("query", [
    "delete from risultati", "with x as (select 1) delete from _risultati", "update _risultati set riga = 0",
    "insert into _verdetti values (1,2,3,4,5,6,7,8,9)", "drop view risultati", "pragma query_only = off",
    "attach database ':memory:' as altro", "select load_extension('x')", "create table t (x)",
    "with x as (select 1) insert into _strumenti select 1,2,3,4,5,6",
])
def test_chiedi_sql_resta_in_sola_lettura(dati_chiedi, query):
    """Il database e' in memoria (lo si riempie, poi si chiude): non c'e' un file da aprire con mode=ro, la sola
    lettura la fanno query_only e l'autorizzatore, che accetta solo select, letture, funzioni e ricorsione."""
    testo, errore = chiedi.esegui_strumento(dati_chiedi, "sql", {"query": query})
    assert errore and json.loads(testo)["errore"].startswith("sola lettura: qui si fanno solo domande")
    assert chiedi.sql(dati_chiedi, {"query": "select count(*) as n from risultati"})["dati"] == [{"n": 30}]
    assert leggi.sql("select count(*) as n from verdetti") == [{"n": 0}]


# ------------------------------------------------------------------ 88: flow-js, le funzioni divise
# Ogni chiamata delle funzioni divise al punto 88 (ingressi e uscita, o lo stato che cambiano) e' registrata su tutti
# gli alberi salvati dei collaudi di flow-js piu' quelli di CASI_FLOW_JS_116, scritti per toccare ogni ramo; le
# impronte sono state prese sul codice prima di dividerle, e rifatte nella 1.2.2 dopo aver letto uno per uno i risultati
# cambiati (i controlli che non bastano, il codice dopo il redirect di Next.js). Gli alberi nuovi sono in flow_js_alberi_116.json; per
# rifarli dopo aver cambiato un caso:
#     TCV_TOOLS_DIR=<cartella che contiene flow-js/node> python tests/test_pulizia116.py
ALBERI_116 = Path(__file__).with_name("flow_js_alberi_116.json")
CASI_FLOW_JS_116: dict[str, dict[str, str]] = {
    "server_e_pozzi": {
        "server.js": r'''const express = require("express");
const axios = require("axios");
const util = require("util");
const fs = require("fs");
const path = require("path");
const { exec, spawn } = require("child_process");
const helpers = require("some-helpers");
const open = require("open");
const opn = require("opn");
const { redirect } = require("next/navigation");
const app = express();
const api = axios.create({ baseURL: "https://api.example.com/" });

app.get("/a", (req, res) => {
  const h = req.get("X-Cmd");
  exec(h);
  const inner = req.request;
  exec(inner.query.x);
  setTimeout(req.query.code, 10);
  setTimeout(() => 1, 10);
  new Function("a", req.query.body);
  res.setHeader("Location", req.query.to);
  res.writeHead(302, { Location: req.query.next });
  res.writeHead(200, { "Content-Type": "text/html" });
  res.redirect(req.query.r);
  redirect(req.query.n);
  res.send("<b>" + req.query.name + "</b>");
  res.sendFile(req.query.file);
  fs.rename(req.query.a, req.query.b);
  fs.readFile(req.query.p, () => 1);
  api.get(req.query.url);
  axios({ url: req.query.u2 });
  open(req.query.o);
  opn(req.query.o2);
  const fmt = util.format("ls %s", req.query.dir);
  exec(fmt);
  const clean = helpers.escapeHtml(req.query.t);
  res.send(clean);
  const s = helpers.sanitize(req.query.t2);
  res.send(s);
  const r1 = req.query.n1.replace(/[^a-z0-9]/g, "");
  exec("echo " + r1);
  const r2 = req.query.n2.replace("a", "b");
  exec("echo " + r2);
  const r3 = req.query.n3.replace(/'/g, "''");
  exec("echo '" + r3 + "'");
  const r4 = req.query.n4.replace(/[^a-z]/g, "$1");
  exec(r4);
});

app.post("/b", (rq, out) => {
  out.download(rq.body.f);
  out.end("<p>" + rq.body.h);
  const x = makeThing();
  x.redirect(rq.body.r);
  NextResponse.redirect(rq.body.r2);
  const list = rq.body.items;
  const words = list.flatMap((w) => w.split(","));
  exec(words.join(" "));
  const mapped = list.map((w) => w.trim());
  exec(mapped[0]);
  const got = fetch(rq.body.u).then((r) => r.text()).catch((e) => e).finally(() => 0);
  got.then((t) => exec(t));
  const parts = [];
  parts.push(rq.body.p1);
  exec(parts.join(" "));
  const m = new Map();
  m.set("k", rq.body.v);
  exec(m.get("k"));
  const sorted = list.filter(Boolean).concat(rq.body.more);
  exec(sorted[1]);
  const red = list.reduce((acc, v) => acc + v, rq.body.start);
  exec(red);
  list.forEach((v) => 0);
  helpers.register(handler);
  list.forEach(handler);
  const all = Promise.all([rq.body.q1]);
  exec(Object.keys(rq.body).join(""));
  exec(JSON.parse(rq.body.j).cmd);
  const re = new RegExp("^[a-z0-9]+$");
  if (re.test(rq.body.name)) exec(rq.body.name);
  const re2 = RegExp(rq.body.pat, "i");
  const re3 = new RegExp("x", "g");
  if (re2.test(rq.body.z)) exec(rq.body.z);
  exec(Math.floor(rq.body.n) + "");
  exec(parseInt(rq.body.n2) + "");
  exec(rq.body.s.indexOf("a") + "");
  exec(encodeURIComponent(rq.body.e));
  const ws = new WebSocket(rq.body.ws);
});

function handler(item) {
  exec(item);
}

function makeThing() {
  return {};
}

function koa(ctx) {
  exec(ctx.request.body.cmd);
  exec(ctx.req.url);
  exec(ctx.query.q);
  exec(ctx.state.user);
}

function plain(req) {
  return req.json();
}
exec(plain({}));

module.exports = { koa };
''',
    },
    "browser": {
        "pagina.js": r'''const h = location.hash.slice(1);
location.assign(h);
location.replace(h);
window.open(h);
document.write(location.search);
document.writeln(document.referrer);
const el = document.getElementById("x");
el.insertAdjacentHTML("beforeend", location.hash);
el.innerHTML = document.location.href;
el.innerHTML = window.name;
const frag = document.createRange().createContextualFragment(location.search);
$("#y").html(location.hash);
$.html(location.hash);
jQuery("#z").html(h);
const u = new URL(location.href);
if (/(^|\.)example\.com$/.test(u.hostname)) location.href = h;
const { hostname, protocol } = new URL(h);
if (hostname === "example.com") location.href = h;
const host = new URL(h).hostname;
if (host === "example.com") location.href = h;
let vuota;
const ok = /^[a-z]+$/.test(h);
if (ok) el.innerHTML = h;
let ok2;
ok2 = h.startsWith("https://example.com/");
if (ok2) location.href = h;
const a = Math.random() > 0.5 ? [h, 1] : [2, h];
el.innerHTML = a[0];
const argomenti = process.argv;
const primo = process.argv[0];
const secondo = process.argv[1];
eval(process.argv[2]);
eval(process.env.CODE);
const params = new URLSearchParams(location.search);
const obj = {};
obj[h](1);
setTimeout(location.hash, 0);
const rel0 = path.relative("/a", helperP());
const u3 = new URL(helperP());
const { search, ...resto } = new URL(h);
const { pathname } = new URL(helperP());
const hh1 = foo().bar;
const hh2 = new URL(helperP()).hostname;
''',
        "app/page.jsx": r'''import { useSearchParams, useParams } from "next/navigation";
import { useRouter } from "next/router";
import { cookies, headers } from "next/headers";
import { useParams as rrParams } from "react-router-dom";

export default function Pagina() {
  const sp = useSearchParams();
  const p = useParams();
  const rp = rrParams();
  const router = useRouter();
  const c = cookies();
  const hd = headers();
  eval(sp.get("x"));
  eval(p.id);
  eval(rp.id);
  eval(router.query.next);
  eval(router.asPath);
  eval(c.get("s"));
  eval(hd.get("h"));
  return <div dangerouslySetInnerHTML={{ __html: router.query.html }} />;
}
''',
        "pages/scheda.js": r'''export async function getServerSideProps(c) {
  eval(c.query.x);
  eval(c.req.headers.cookie);
  eval(c.params.id);
  return { props: {} };
}

export function generateMetadata(context) {
  eval(context.query.y);
  eval(context.req.url);
  return {};
}
''',
    },
    "controlli": {
        "guardie.js": r'''const express = require("express");
const fs = require("fs");
const path = require("path");
const validator = require("validator");
const uuid = require("uuid");
const { exec } = require("child_process");
const app = express();
const ALLOWED = new Set(["ls", "pwd"]);
const BASE = "/srv/files";

class Validator {
  isSafe(p) {
    return p === "a" || p === "b";
  }
  check(cmd) {
    if (this.isSafe(cmd)) exec(cmd);
    if (this.nothing(cmd)) exec(cmd);
  }
}

function isSafePath(p) {
  return !p.includes("..");
}

function isKnown(x) {
  return ["a", "b"].includes(x);
}

app.get("/g", (req, res) => {
  const q = req.query;
  const v = new Validator();
  if (v.isSafe(q.a)) exec(q.a);
  if (["ls", "pwd"].includes(q.b)) exec(q.b);
  if (ALLOWED.has(q.c)) exec(q.c);
  if (q.list.includes(q.d)) exec(q.d);
  if (q.p.includes("..")) return res.end();
  fs.readFile(q.p, () => 1);
  if (/^[a-z]+$/.test(q.e)) exec(q.e);
  if (/^\d+$/.exec(q.f)) exec(q.f);
  if (/^[a-z]+$/m.test(q.f2)) exec(q.f2);
  if (/^https?:\/\//.test(q.f3)) res.redirect(q.f3);
  if (q.g.match(/^[a-z]+$/)) exec(q.g);
  if (q.g2.match(/x/)) exec(q.g2);
  const target = path.resolve(BASE, q.h);
  const rel = path.relative(BASE, target);
  if (rel.startsWith("..")) return res.end();
  fs.readFile(target, () => 1);
  if (q.i.startsWith("https://example.com/")) res.redirect(q.i);
  if (q.i2.startsWith("/")) res.redirect(q.i2);
  if (q.i3.startsWith("http:")) res.redirect(q.i3);
  if (q.i4.startsWith(BASE)) fs.readFile(q.i4, () => 1);
  if (helper().startsWith("a")) exec(q.i5);
  if (validator.isInt(q.j)) exec(q.j);
  if (validator.isInt()) exec(q.j0);
  if (uuid.validate(q.k)) exec(q.k);
  if (other.validate(q.k2)) exec(q.k2);
  if (validator.isEmail(q.l)) fs.readFile(q.l, () => 1);
  if (validator.isEmail(helper())) exec(q.l2);
  if (isFinite(q.m)) exec(q.m);
  if (Number.isInteger(q.m2)) exec(q.m2);
  if (isNaN(q.n)) return res.end();
  exec(q.n);
  if (isUUID(q.o)) exec(q.o);
  if (isSafePath(q.r)) fs.readFile(q.r, () => 1);
  if (isKnown(q.s)) exec(q.s);
  if (unknownCheck(q.t)) exec(q.t);
  if (check()) exec(q.u);
  if (q.w.trim().toLowerCase() === "yes") exec(q.w);
  if (String(q.x) === "1") exec(q.x);
  if (typeof q.y === "number") exec(q.y);
  if ("k" in q) exec(q.k3);
  const u = new URL(q.z);
  if (u.protocol === "https:") res.redirect(q.z);
  if (/(^|\.)example\.com$/.test(u.host)) res.redirect(q.z);
  if (q.aa.includes()) exec(q.aa);
  if (/x/.test()) exec(q.ab);
  if (q.ac.match()) exec(q.ac);
  if (q.ad.startsWith()) exec(q.ad);
  if (validator.isEmail()) exec(q.ae);
  if (uuid.validate()) exec(q.af);
});

function helper() {
  return "a";
}
''',
    },
    "classi_e_chiamate": {
        "classi.js": r'''const { exec } = require("child_process");
const { ipcMain, shell, BrowserWindow } = require("electron");

class Base {
  constructor(cmd) {
    this.cmd = cmd;
  }
  run() {
    exec(this.cmd);
  }
}

class Figlio extends Base {
  constructor(cmd) {
    super(cmd);
  }
}

function runner(x) {
  exec(x);
}

function escapeHtml(s) {
  return s.replace(/[<>&]/g, "");
}

ipcMain.handle("apri", (event, p, u, code) => {
  shell.openPath(p);
  shell.openExternal(u);
  const f = new Figlio(code);
  f.run();
  runner.call(null, code);
  runner.apply(null, [code]);
  const legato = runner.bind(null);
  legato(code);
  const win = new BrowserWindow({});
  win.loadURL(u);
  win.webContents.executeJavaScript(code);
  document.body.innerHTML = escapeHtml(code);
  const s2 = getShell();
  s2.openPath(p);
  const shell2 = getShell();
  const shell3 = shell2;
});

function getShell() {
  return {};
}
''',
        "altro.js": r'''const { ipcMain } = require("electron");
ipcMain.on("x", (e, p) => {
  const shell = getShell();
  shell.openPath(p);
  shell.openExternal(p);
  const win = getWin();
  win.loadURL(p);
});
''',
    },
}


def _segno(p) -> str:
    """Una prova di un dato: il nome dell'operazione, o la nota di un controllo che non basta."""
    return repr(p) if not hasattr(p, "tipi") else repr([sorted(p.tipi), str(p.testo), p.file, p.riga, p.se_risolto])


def _forma(x):
    """Un valore di flow-js (Value, nodi, insiemi, origini) in forma confrontabile e ordinata."""
    from tcv.tools import flow_js
    if isinstance(x, flow_js.Value):
        return {"labels": sorted([repr(o), sorted(map(_segno, c)), [list(s) for s in t]] for o, (c, t) in x.labels.items()),
                "funcs": sorted(x.funcs), "name": x.name, "cls": x.cls, "ctor": x.ctor,
                "props": None if x.props is None else sorted([k, _forma(v)] for k, v in x.props.items()),
                "items": None if x.items is None else [_forma(v) for v in x.items], "sql": x.sql, "html": x.html}
    if isinstance(x, (list, tuple)):
        return [_forma(v) for v in x]
    if isinstance(x, dict):
        return sorted(([_forma(k), _forma(v)] for k, v in x.items()), key=repr)
    if isinstance(x, (set, frozenset)):
        return sorted(map(_segno, x))
    if x is None or isinstance(x, (str, int, float, bool)):
        return x
    return repr(x)


def _registra_flow_js(monkeypatch) -> dict[str, list[str]]:
    from tcv.tools import flow_js
    W = flow_js.Walker
    visti: dict[str, list[str]] = {}

    def segna(nome, ingressi, uscita):
        visti.setdefault(nome, []).append(json.dumps([_forma(ingressi), _forma(uscita)], ensure_ascii=False))

    def avvolgi(nome, senza_env=True):
        originale = getattr(W, nome)

        def f(self, *a):
            out = originale(self, *a)
            segna(nome, [self.mod.path, *(a[:-1] if senza_env else a)], out)
            return out
        monkeypatch.setattr(W, nome, f)
        return f

    for nome in ("library_result", "_sinks_of", "_guards_call", "_member_source"):
        avvolgi(nome, senza_env=nome != "_member_source")
    e_call = avvolgi("_e_call")
    monkeypatch.setitem(flow_js._EXPRESSIONS, "call", e_call)

    track = W._track

    def _track(self, pat, init, env, costante=False):
        track(self, pat, init, env, costante)
        segna("_track", [self.mod.path, pat, init], [self.checks, self.relative, self.urls])
    monkeypatch.setattr(W, "_track", _track)

    join = flow_js.join

    def join_registrato(values):
        vs = list(values)
        out = join(vs)
        segna("join", vs, out)
        return out
    monkeypatch.setattr(flow_js, "join", join_registrato)
    return visti


# Un argomento mancante (None) non esce dal lettore di oggi, ma _e_call lo accetta: un albero scritto a mano.
_ALBERO_A_MANO = {"mano.js": {"p": "mano.js", "f": [], "c": [], "b": [
    ["expr", 1, ["call", 1, ["id", 1, "eval"], [None, ["mem", 1, ["id", 1, "location"], "hash", None]], 0]],
    ["expr", 2, ["call", 2, ["id", 2, "eval"], [["mem", 2, ["id", 2, "location"], "hash", None], None], 0]]]}}


def _tutti_gli_alberi() -> list[dict]:
    # gli alberi del giro 13 (casi delle callback e delle assegnazioni)
    from test_complessita13 import _G4_ALBERI_JS
    serie = [json.loads(zlib.decompress(base64.b64decode("".join(_G4_ALBERI_JS)))), _ALBERO_A_MANO]
    for nome in ("flow_js_alberi.json", "flow_js_alberi_g13b.json", "flow_js_alberi_116.json"):
        percorso = Path(__file__).with_name(nome)
        if percorso.exists():
            serie += [d["alberi"] for _, d in sorted(json.loads(percorso.read_text(encoding="utf-8")).items())]
    return serie


IMPRONTE_FLOW_JS = {
    "_e_call": "0223a4ef56525894", "_guards_call": "2859be3a8d33237b", "_member_source": "1306a762d5cbb1d7",
    "_sinks_of": "18aa8b9b6418d5ec", "_track": "e377ff6479762aac", "join": "b05136d3926f9b66",
    "library_result": "36e4e2b156140dbb", "trovati": "e9f56af2cd68989b",
}


def test_flow_js_funzioni_divise_come_prima(monkeypatch):
    from tcv.tools import flow_js
    visti = _registra_flow_js(monkeypatch)
    trovati = []
    for alberi in _tutti_gli_alberi():
        risultati, _ = flow_js.analyze(alberi, flow_js.Resolver(alberi, {}))
        trovati.append(sorted(json.dumps(f.to_dict(), sort_keys=True, default=str) for f in risultati))
    visti["trovati"] = [json.dumps(t) for t in trovati]
    impronte = {nome: hashlib.sha1("\n".join(sorted(righe)).encode("utf-8"), usedforsecurity=False).hexdigest()[:16]
                for nome, righe in sorted(visti.items())}
    conti = {nome: len(righe) for nome, righe in sorted(visti.items())}
    assert impronte == IMPRONTE_FLOW_JS, (impronte, conti)


def _impronta_casi(sorgenti: dict[str, str]) -> str:
    return hashlib.sha256(json.dumps(sorgenti, sort_keys=True).encode("utf-8")).hexdigest()[:16]


def test_flow_js_alberi_116_aggiornati():
    """Gli alberi salvati sono quelli dei sorgenti di CASI_FLOW_JS_116."""
    salvati = json.loads(ALBERI_116.read_text(encoding="utf-8"))
    assert {k: v["impronta"] for k, v in salvati.items()} == {
        k: _impronta_casi(v) for k, v in CASI_FLOW_JS_116.items()}, "un caso e' cambiato: rifare gli alberi"


def _leggi_alberi(cartella: Path, sorgenti: dict[str, str]) -> dict[str, dict]:
    from tcv.runner import run, which
    from tcv.tools import flow_js
    for rel, testo in sorgenti.items():
        (cartella / rel).parent.mkdir(parents=True, exist_ok=True)
        (cartella / rel).write_text(testo, encoding="utf-8")
    elenco, uscita = cartella / "_elenco.json", cartella / "_alberi.jsonl"
    elenco.write_text(json.dumps([[r, str(cartella / r)] for r in sorgenti]), encoding="utf-8")
    res = run([which("node") or "node", str(flow_js.SCRIPT), str(flow_js.parser_dir()), str(elenco), str(uscita)])
    assert res.returncode == 0, res.stderr
    return {d["p"]: d for d in map(json.loads, uscita.read_text(encoding="utf-8").splitlines())}


def test_flow_js_alberi_116_come_il_lettore(tmp_path):
    """Con @babel/parser installato: gli alberi salvati sono quelli che il lettore scrive oggi."""
    from tcv.runner import which
    from tcv.tools import flow_js
    if not (which("node") and flow_js.parser_version()):
        pytest.skip("Node.js o @babel/parser non installati (tcv setup --only flow-js)")
    salvati = json.loads(ALBERI_116.read_text(encoding="utf-8"))
    for nome, sorgenti in CASI_FLOW_JS_116.items():
        assert _leggi_alberi(tmp_path / nome, sorgenti) == salvati[nome]["alberi"], f"alberi di {nome} vecchi"


if __name__ == "__main__":
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        tutti = {nome: {"impronta": _impronta_casi(s), "alberi": _leggi_alberi(Path(tmp) / nome, s)}
                 for nome, s in CASI_FLOW_JS_116.items()}
    ALBERI_116.write_text("{\n" + ",\n".join(f"{json.dumps(k)}: {json.dumps(v, separators=(',', ':'))}"
                                              for k, v in tutti.items()) + "\n}\n", encoding="utf-8")
    print(f"scritti {ALBERI_116}")
