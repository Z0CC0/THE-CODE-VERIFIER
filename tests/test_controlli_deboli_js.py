"""Il controllo che c'e' ma non basta, visto da flow-js: si segnala e si dice perche'; quello giusto, scritto nello stesso
posto, non si segnala. Ogni coppia cambia solo il controllo.

Gli alberi li scrive @babel/parser: per non scaricarlo nei collaudi sono salvati in flow_js_alberi_deboli.json. Per rifarli
dopo aver cambiato un caso o flow-js.mjs:

    TCV_TOOLS_DIR=<cartella che contiene flow-js/node> python tests/test_controlli_deboli_js.py
"""

import json
import sys
from pathlib import Path

import pytest

from tcv.runner import run, which
from tcv.tools import flow_js

ALBERI = Path(__file__).with_name("flow_js_alberi_deboli.json")
TESTA = """const fs = require("fs"), path = require("path"), cp = require("child_process"), app = require("express")();
const BASE = "/srv/dati", SITI = ["sito.it", "www.sito.it"];
"""

# nome -> (controllo debole, controllo giusto, il resto della funzione, tipo, un pezzo del perche')
COPPIE = {
    "lookup che vede solo i nomi": (
        "const u = new URL(v); const lookup = (h, o, f) => dns.lookup(h, o, (e, ip) => f(vietati.check(ip) ? new Error('no') : e, ip, 4));",
        "const u = new URL(v); if (net.isIP(u.hostname)) return;"
        " const lookup = (h, o, f) => dns.lookup(h, o, (e, ip) => f(vietati.check(ip) ? new Error('no') : e, ip, 4));",
        "http.get(u, { lookup }, (r) => r.pipe(res));", "url", "Node non la chiama"),
    "prefisso senza separatore": (
        "const p = path.resolve(BASE, v); if (!p.startsWith(BASE)) return;",
        "const p = path.resolve(BASE, v); if (!p.startsWith(BASE + path.sep)) return;",
        "fs.readFile(p, () => {});", "path", "la cartella accanto passa"),
    "prefisso con il separatore nel testo": (
        "const p = path.join(BASE, v); if (!p.startsWith(`${BASE}`)) throw new Error('no');",
        "const p = path.join(BASE, v); if (!p.startsWith(`${BASE}/`)) throw new Error('no');",
        "fs.readFile(p, () => {});", "path", "la cartella accanto passa"),
    "percorso non risolto": (
        "const p = BASE + '/' + v; if (!p.startsWith(BASE + '/')) return;",
        "const p = path.normalize(BASE + '/' + v); if (!p.startsWith(BASE + '/')) return;",
        "fs.readFile(p, () => {});", "path", "prima di togliere i"),
    "tolti i punti": (
        "const p = v.replace(/\\.\\.\\//g, '');", "const p = path.basename(v);",
        "res.sendFile(path.join(BASE, p));", "path", "toglie «../» una volta sola"),
    "tolti i punti con un testo": (
        "const p = v.split('?')[0].replace('../', '');", "const p = path.normalize(v).replace(/^(\\.\\.(\\/|\\\\|$))+/, '');",
        "res.sendFile(path.join(BASE, p));", "path", "«....//»"),
    "cercati solo i punti": (
        "if (v.includes('..')) return; const p = path.resolve(BASE, v);",
        "if (v.includes('..')) return; const p = path.join(BASE, v);",
        "fs.readFile(p, () => {});", "path", "comincia con /"),
    "cercati i punti dopo l'unione": (
        "const p = path.join(BASE, v); if (p.includes('..')) return;", "if (v.includes('..')) return; const p = path.join(BASE, v);",
        "fs.readFile(p, () => {});", "path", "dopo path.join"),
    "cercati i punti, unito in una funzione": (
        "const in_ = (d, r) => path.resolve(d, ...r.split('/')); if (v.includes('..')) return; const p = in_(BASE, v);",
        "const in_ = (d, r) => path.join(d, ...r.split('/')); if (v.includes('..')) return; const p = in_(BASE, v);",
        "fs.readFile(p, () => {});", "path", "comincia con /"),
    "nome con le cartelle in un'espressione": (
        "if (!/^(?:a\\.json|[\\w./-]+\\.json)$/.test(v) || v.includes('..')) return;",
        "if (!/^(?:a\\.json|dati\\/\\w[\\w.-]*\\.json)$/.test(v) || v.includes('..')) return;",
        "fs.readFile(path.resolve(BASE, v), () => {});", "path", "comincia con /"),
    "prefisso normalizzato": (
        "const b = path.normalize(BASE); const p = path.normalize(path.join(BASE, v)); if (!p.startsWith(b)) return;",
        "const b = path.normalize(BASE + '/'); const p = path.normalize(path.join(BASE, v)); if (p !== path.normalize(BASE) && !p.startsWith(b)) return;",
        "fs.readFile(p, () => {});", "path", "la cartella accanto passa"),
    "cartella scritta nel codice, il resto controllato": (
        "if (!v.startsWith('temi/') || !v.slice('temi/'.length).endsWith('.css')) return;",
        "if (!v.startsWith('temi/') || v.slice('temi/'.length).includes('..')) return;",
        "fs.readFile(path.resolve(BASE, v), () => {});", "path", ""),
    "il resto controllato, l'inizio no": (
        "if (v.slice('temi/'.length).includes('..')) return;", "if (!v.startsWith('temi/') || v.includes('..')) return;",
        "fs.readFile(path.resolve(BASE, v), () => {});", "path", ""),
    "solo l'estensione": (
        "if (!v.endsWith('.pdf')) return;", "if (!v.endsWith('.pdf') || path.basename(v) !== v) return;",
        "fs.readFile(path.join(BASE, v), () => {});", "path", "come finisce il nome"),
    "decodificato dopo": (
        "if (v.includes('/')) return; const p = decodeURIComponent(v);", "const p = decodeURIComponent(v); if (p.includes('/')) return;",
        "fs.readFile(path.join(BASE, p), () => {});", "path", "ancora codificato"),
    "fine del sito senza punto": (
        "const u = new URL(v); if (!u.hostname.endsWith('sito.it')) return;",
        "const u = new URL(v); if (u.hostname !== 'sito.it' && !u.hostname.endsWith('.sito.it')) return;",
        "res.send(await fetch(u));", "url", "punto davanti"),
    "fine del sito in un elenco": (
        "const h = new URL(v).hostname; if (!SITI.some((s) => h.endsWith(s))) return;",
        "const h = new URL(v).hostname; if (!SITI.some((s) => h === s || h.endsWith('.' + s))) return;",
        "res.send(await fetch(v));", "url", "punto davanti"),
    "fine del sito in un'espressione": (
        "const h = new URL(v).hostname; if (!/sito\\.it$/.test(h)) return;",
        "const h = new URL(v).hostname; if (!/(^|\\.)sito\\.it$/.test(h)) return;",
        "res.send(await fetch(v));", "url", "punto davanti"),
    "nome del sito cercato dentro": (
        "if (!v.includes('sito.it')) return;", "if (!SITI.includes(new URL(v).hostname)) return;",
        "res.send(await fetch(v));", "url", "in un punto qualsiasi"),
    "inizio dell'indirizzo": (
        "if (!v.startsWith('https://sito.it')) return;", "if (!v.startsWith('https://sito.it/')) return;",
        "res.redirect(v);", "redirect", "solo l'inizio dell'indirizzo"),
    "solo il protocollo": (
        "const u = new URL(v); if (u.protocol !== 'https:') return;",
        "const u = new URL(v); if (u.protocol !== 'https:' || !SITI.includes(u.host)) return;",
        "res.send(await fetch(v));", "url", "non a quale sito porta"),
    "una barra sola": (
        "const p = v.startsWith('/') ? v : '/';", "const p = v.startsWith('/') && !v.startsWith('//') ? v : '/';",
        "res.redirect(p);", "redirect", "//altro.com"),
    "siti vietati": (
        "if (['localhost', '127.0.0.1'].some((s) => new URL(v).hostname === s)) return;",
        "if (!['sito.it', 'cdn.sito.it'].some((s) => new URL(v).hostname === s)) return;",
        "res.send(await fetch(v));", "url", "in altri modi"),
    "indirizzo cercato prima": (
        "const u = new URL(v); const { address } = await require('dns').promises.lookup(u.hostname);\n  if (isPrivate(address)) return;",
        "const u = new URL(v); if (!SITI.includes(u.hostname)) return;",
        "res.send(await fetch(v));", "url", "lo cerca di nuovo"),
    "espressione senza la fine": (
        "if (!/^[a-z0-9_]+/.test(v)) return;", "if (!/^[a-z0-9_]+$/.test(v)) return;",
        "cp.exec('mostra ' + v);", "shell", "non copre tutto il testo"),
    "espressione su piu' righe": (
        "if (!/^\\w+$/m.test(v)) return;", "if (!/^\\w+$/.test(v)) return;",
        "cp.exec('mostra ' + v);", "shell", "una riga giusta"),
    "espressione larga": (
        "if (!v.match(/^[^\\n]{1,40}$/)) return;", "if (!v.match(/^[\\w.-]{1,40}$/)) return;",
        "cp.exec('mostra ' + v);", "shell", "lascia passare"),
    "elenco di testi vietati": (
        "if ([';', '|', '&&'].some((s) => v.includes(s))) return;", "if (!['a', 'b'].includes(v)) return;",
        "cp.exec(`mostra ${v}`);", "shell", "lascia passare tutti gli altri"),
    "segni vietati": (
        "if (/[;&|]/.test(v)) return;", "if (/[^a-z0-9]/.test(v)) return;",
        "cp.exec(`mostra ${v}`);", "shell", "lascia passare tutti gli altri"),
    "controllo dopo l'uso": (
        "fs.unlinkSync(path.join(BASE, v));\n  if (v.includes('/')) return;", "if (v.includes('/')) return; fs.unlinkSync(path.join(BASE, v));",
        "res.end();", "path", "arriva dopo"),
    "controllo in un ramo solo": (
        "if (v.includes('/')) { console.log('strano'); }", "if (v.includes('/')) { return res.end(); }",
        "fs.unlinkSync(path.join(BASE, v));", "path", "solo dentro il suo if"),
    "solo la prima virgoletta": (
        "const p = v.replace(\"'\", \"''\");", "const p = v.replaceAll(\"'\", \"''\");",
        "db.query(`SELECT * FROM t WHERE nome = '${p}'`);", "sql", "solo la prima volta"),
    "virgolette raddoppiate senza virgolette": (
        "const q = 'SELECT * FROM t WHERE id = ' + v.replace(/'/g, \"''\");",
        "const q = \"SELECT * FROM t WHERE id = '\" + v.replace(/'/g, \"''\") + \"'\";",
        "db.query(q);", "sql", "non sta fra virgolette"),
    "barra davanti alla virgoletta": (
        "const q = \"SELECT * FROM t WHERE id = '\" + v.replace(/'/g, \"\\\\'\") + \"'\";",
        "const q = 'SELECT * FROM t WHERE id = ' + Number(v);",
        "db.query(q);", "sql", "barra rovescia"),
    "protezione dell'HTML in un comando": (
        "const p = require('escape-html')(v);", "const p = require('shell-quote').quote([v]);",
        "cp.exec('mostra ' + p);", "shell", "protegge una pagina HTML"),
    "HTML dentro uno script": (
        "const p = `<script>var a = \"${escapeHtml(v)}\"</script>`;", "const p = `<p title=\"${escapeHtml(v)}\">a</p>`;",
        "res.send(p);", "html", "dentro uno script"),
    "HTML in un collegamento": (
        "const p = `<a href=\"${escapeHtml(v)}\">vai</a>`;", "const p = `<a href=\"/cerca?q=${escapeHtml(v)}\">vai</a>`;",
        "res.send(p);", "html", "javascript:"),
    "JSON in uno script": (
        "const p = `<script>var a = ${JSON.stringify(v)}</script>`;",
        "const p = `<script>var a = ${JSON.stringify(v).replace(/</g, '\\\\u003c')}</script>`;",
        "res.send(p);", "html", "</script>"),
    "tolti i tag": (
        "const p = '<p>' + v.replace(/<script>/gi, '') + '</p>';", "const p = '<p>' + v.replace(/</g, '&lt;') + '</p>';",
        "res.send(p);", "html", "una volta sola"),
    "testo cercato nel codice serializzato": (
        "if (v.includes('_$$ND_FUNC$$_')) return; const r = require('node-serialize').unserialize(v);", "const r = JSON.parse(v);",
        "res.json(r);", "deserialization", "in un altro modo"),
    "il modulo vm": (
        "const r = require('vm').runInNewContext(v, {});", "const r = Number(v);",
        "res.json(r);", "code", "non e' un recinto"),
    "espressione cercata, lunghezza": (
        "if (v.length > 40) return; const p = v;", "const p = v.replace(/[.*+?^${}()|[\\]\\\\]/g, '\\\\$&');",
        "res.json(['a'].filter((x) => new RegExp(p, 'i').test(x)));", "regex", "sei caratteri"),
}

# ------------------------------------------------------------------ file interi: nome -> (file, i tipi trovati)
INTERI: dict[str, tuple[dict[str, str], list[str]]] = {
    "funzione che controlla e nessuno la guarda": ({"a.js": TESTA + """
const sicuro = (p) => !p.includes("/");
app.get("/x", (req, res) => { const v = req.query.v; sicuro(v); fs.readFile(path.join(BASE, v), () => {}); });
"""}, ["path"]),
    "percorso scritto in una funzione dopo il controllo": ({"a.js": TESTA + """
const leggi = (d, r, f) => fs.readFile(path.join(d, r), f);
app.get("/x", (req, res) => { const v = req.query.v; if (v.includes("..")) return; leggi(BASE, v, () => {}); });
"""}, []),
    "percorso scritto in una funzione senza controllo": ({"a.js": TESTA + """
const leggi = (d, r, f) => fs.readFile(path.join(d, r), f);
app.get("/x", (req, res) => { leggi(BASE, req.query.v, () => {}); });
"""}, ["path"]),
    "tolta la fine del nome, poi risolto e controllato": ({"a.ts": TESTA + """
function dentro(base: string, nome: string) {
  const b = path.normalize(base + "/"), p = path.normalize(path.join(base, nome));
  return p === path.normalize(base) || p.startsWith(b) ? p : null;
}
app.get("/x", (req, res) => { const p = dentro(BASE, req.query.v.replace(/\\?v=\\d+$/, "")); if (p) fs.readFile(p, () => {}); });
"""}, []),
    "contenuto di un file scelto da fuori": ({"a.js": TESTA + """
const { readFile } = require("node:fs/promises");
const nome = (req) => path.join(BASE, path.basename(req.query.f));
function carica(p) { return JSON.parse(fs.readFileSync(p, "utf8")); }
app.get("/a", (req, res) => { cp.exec("git tag " + fs.readFileSync(nome(req), "utf8")); });
app.get("/b", async (req, res) => { cp.exec("git tag " + (await readFile(nome(req), "utf8")).trim()); });
app.get("/c", (req, res) => { cp.exec("git tag " + carica(nome(req)).versione); });
app.get("/d", (req, res) => { fs.createReadStream(nome(req)).on("data", (riga) => cp.exec("git tag " + riga)); });
"""}, []),
    "contenuto di un file caricato": ({"a.js": TESTA + """
const caricato = require("multer")({ dest: "/tmp/x" }).single("f");
function carica(p) { return JSON.parse(fs.readFileSync(p, "utf8")); }
app.post("/a", caricato, (req, res) => { cp.exec("git tag " + carica(req.file.path).versione); fs.unlink(req.file.path, () => {}); });
"""}, ["shell"]),
    "nome di un file caricato": ({"a.js": TESTA + """
const caricati = require("multer")({ dest: "/tmp/x" }).array("f");
app.post("/a", caricati, (req, res) => { for (const f of req.files) fs.renameSync(f.path, path.join(BASE, f.originalname)); });
"""}, ["path"]),
    "nome di un file caricato scelto dal programma": ({"a.js": TESTA + """
const multer = require("multer");
const dove = multer.diskStorage({ destination: BASE, filename: (req, file, cb) => cb(null, file.originalname) });
app.post("/a", multer({ storage: dove }).single("f"), (req, res) => { fs.readFile(req.file.path, () => {}); });
"""}, ["path"]),
    "nome dato dal server a un file caricato": ({"a.js": TESTA + """
const caricati = require("multer")({ dest: "/tmp/x" }).array("f");
app.post("/a", caricati, (req, res) => { for (const f of req.files) { fs.renameSync(f.path, path.join(BASE, f.filename)); } });
"""}, []),
    "gli argomenti del comando tolti i primi due": ({"a.js": TESTA + """
const argv = process.argv.slice(2);
cp.exec("git log " + argv[0]);
"""}, ["shell"]),
    "node e il nome del programma": ({"a.js": TESTA + """
cp.exec(process.argv[0] + " " + process.argv[1]);
"""}, []),
    "la richiesta porta una riga di comando": ({"a.js": TESTA + """
function main(argv = process.argv.slice(2)) { fs.readFile(argv[0], () => {}); cp.exec("git log " + argv[1]); }
app.get("/x", (req, res) => { main(req.query.argv); });
"""}, ["shell"]),
    "la richiesta non porta una riga di comando": ({"a.js": TESTA + """
function main(argv = []) { fs.readFile(argv[0], () => {}); }
app.get("/x", (req, res) => { main(req.query.argv); });
"""}, ["path"]),
    "cartella e nome controllati in un'altra funzione": ({"a.js": TESTA + """
const TEMI = "temi";
const nomeBuono = (n) => typeof n === "string" && !n.startsWith(".") && !n.includes("..") && !/[\\\\/:*?]/.test(n);
function ammesso(p) {
  if (p === "impostazioni.json") return true;
  if (typeof p !== "string" || !p.startsWith(`${TEMI}/`)) return false;
  return nomeBuono(p.slice(TEMI.length + 1));
}
app.get("/x", (req, res) => { const v = req.query.v; if (!ammesso(v)) return; fs.readFile(path.join(BASE, v), () => {}); });
"""}, []),
    "funzione che controlla": ({"a.js": TESTA + """
const sicuro = (p) => !p.includes("/");
app.get("/x", (req, res) => { const v = req.query.v; if (!sicuro(v)) return; fs.readFile(path.join(BASE, v), () => {}); });
"""}, []),
    "funzione che si ferma da sola": ({"a.js": TESTA + """
function pretendi(p) { if (p.includes("/")) throw new Error("no"); }
app.get("/x", (req, res) => { const v = req.query.v; pretendi(v); fs.readFile(path.join(BASE, v), () => {}); });
"""}, []),
    "tipo dichiarato, dato non controllato": ({"a.ts": """
import express from "express"; import { db } from "./db";
const app = express();
function elenco(quanti: number) { return db.query(`SELECT * FROM t LIMIT ${quanti}`); }
app.post("/x", async (req, res) => { res.json(await elenco(req.body.quanti)); });
app.get("/y", async (req, res) => { res.json(await elenco(req.query.quanti as unknown as number)); });
"""}, ["sql"]),
    "tipo dichiarato, dato convertito": ({"a.ts": """
import express from "express"; import { db } from "./db";
const app = express();
function elenco(quanti: number) { return db.query(`SELECT * FROM t LIMIT ${quanti}`); }
app.post("/x", async (req, res) => { res.json(await elenco(Number(req.body.quanti))); });
app.post("/y", async (req, res) => { res.json(await elenco(schema.parse(req.body).quanti)); });
"""}, []),
    "decoratori e classe passata dal costruttore": ({"c.ts": """
import { Body, Controller, Get, Param, ParseIntPipe, Post, Query } from "@nestjs/common";
import type { Servizio } from "./s";
@Controller("x")
export class C {
  constructor(private readonly servizio: Servizio) {}
  @Get() elenco(@Query("ordine") ordine: string) { return this.servizio.elenco(ordine!); }
  @Get(":id") uno(@Param("id", ParseIntPipe) id: number) { return this.servizio.uno(id); }
  @Post() pagina(@Body() dati: { nome: string }) { return `<h1>${dati.nome}</h1>`; }
}
""", "s.ts": """
import { Injectable } from "@nestjs/common";
@Injectable()
export class Servizio {
  private readonly db: any;
  elenco(ordine: string) { return this.db.query(`SELECT * FROM t ORDER BY ${ordine as string}`); }
  uno(id: number) { return this.db.query(`SELECT * FROM t WHERE id = ${id}`); }
}
"""}, ["html", "sql"]),
    "azione del server e rotta di Next": ({"azioni.ts": """
"use server";
import { exec } from "node:child_process";
export async function converti(nome: string) { exec(`convert ${nome} out.png`); }
""", "app/api/x/route.ts": """
export async function GET(request: Request) { const u = new URL(request.url).searchParams.get("u"); return fetch(u!); }
"""}, ["shell", "url"]),
    "funzione nel cloud": ({"a.mjs": """
import { readFile } from "node:fs/promises";
export const handler = async (event) => ({ statusCode: 200, body: await readFile(`/srv/${event.queryStringParameters.f}`, "utf8") });
"""}, ["path"]),
    "promisify, Koa e un throw che ferma": ({"a.js": """
const Router = require("@koa/router"), { exec } = require("child_process"), { promisify } = require("util");
const esegui = promisify(exec), router = new Router();
router.get("/a", async (ctx) => { ctx.body = await esegui("ls " + ctx.query.d); });
router.get("/b", async (ctx) => { const d = ctx.query.d; if (!/^\\w+$/.test(d)) ctx.throw(400); ctx.body = await esegui("ls " + d); });
"""}, ["shell"]),
    "MongoDB": ({"a.js": """
const app = require("express")(), Utente = require("mongoose").model("Utente");
app.post("/a", async (req, res) => res.json(await Utente.findOne({ nome: req.body.nome })));
"""}, ["nosql"]),
    "MongoDB con i testi": ({"a.js": """
const app = require("express")(), Utente = require("mongoose").model("Utente");
app.post("/a", async (req, res) => res.json(await Utente.findOne({ nome: String(req.body.nome), id: req.params.id })));
app.post("/b", async (req, res) => { const { nome } = req.body; if (typeof nome !== "string") return; res.json(await Utente.findOne({ nome })); });
app.post("/c", async (req, res) => res.json(await Utente.findOne({ nome: { $eq: req.body.nome } })));
"""}, []),
    "unione profonda": ({"a.js": TESTA + """
function unisci(a, b) { for (const k in b) { if (typeof b[k] === "object") a[k] = unisci(a[k] || {}, b[k]); else a[k] = b[k]; } return a; }
app.post("/x", (req, res) => res.json(unisci({}, req.body)));
"""}, ["prototype"]),
    "unione profonda che si difende": ({"a.js": TESTA + """
const VIETATE = ["__proto__", "constructor", "prototype"];
function unisci(a, b) { for (const k of Object.keys(b)) { if (VIETATE.includes(k)) continue; a[k] = typeof b[k] === "object" ? unisci({}, b[k]) : b[k]; } return a; }
app.post("/x", (req, res) => res.json(unisci({}, req.body)));
"""}, []),
    "copia di un piano solo": ({"a.js": TESTA + """
app.post("/x", (req, res) => { const a = {}; for (const k in req.body) a[k] = req.body[k]; res.json(a); });
"""}, []),
    "modelli": ({"a.js": TESTA + """
const ejs = require("ejs"), hb = require("handlebars");
app.post("/a", (req, res) => res.json(ejs.render(req.body.modello, {})));
app.post("/b", (req, res) => res.json(hb.compile("<p>" + req.body.modello + "</p>")({})));
"""}, ["template"]),
    "modelli scritti nel codice": ({"a.js": TESTA + """
const ejs = require("ejs"), nunjucks = require("nunjucks"), hb = require("handlebars");
const env = nunjucks.configure({ autoescape: true }), saluto = hb.compile("<p>{{ nome }}</p>");
const MODELLI = new Map([["a", "<p>{{ nome }}</p>"]]);
app.post("/a", (req, res) => res.send(ejs.render("<p><%= nome %></p>", { nome: req.body.nome })));
app.post("/b", (req, res) => res.send(env.renderString(MODELLI.get(req.body.quale), { nome: req.body.nome })));
app.post("/c", (req, res) => res.send(saluto({ nome: req.body.nome })));
"""}, []),
    "modello che non protegge": ({"a.js": TESTA + """
app.post("/a", (req, res) => res.send(require("ejs").render("<p><%- nome %></p>", { nome: "<b>" + req.body.nome })));
"""}, ["html"]),
    "query costruita a pezzi": ({"a.ts": """
import { Repository } from "typeorm"; import { Utente } from "./utente"; import express from "express";
const app = express(); declare const utenti: Repository<Utente>;
app.get("/a", async (req, res) => { res.json(await utenti.createQueryBuilder("u").where("u.attivo = 1").andWhere(`u.nome = '${req.query.nome}'`).getMany()); });
"""}, ["sql"]),
    "query con i parametri": ({"a.ts": """
import { Repository } from "typeorm"; import { Utente } from "./utente"; import express from "express";
const app = express(); declare const utenti: Repository<Utente>;
app.get("/a", async (req, res) => { res.json(await utenti.createQueryBuilder("u").where("u.nome = :nome", { nome: req.query.nome }).getMany()); });
"""}, []),
    "Hono: raw e html": ({"a.js": """
import { Hono } from "hono"; import { html, raw } from "hono/html";
const app = new Hono();
app.get("/a", (c) => c.html(html`<p>${c.req.query("a")}</p>`));
app.get("/b", (c) => c.html(html`<p>${raw(c.req.query("a"))}</p>`));
"""}, ["html"]),
    "cose che somigliano": ({"a.js": TESTA + """
const PAGINE = { a: "/a", b: "/b" };
app.get("/a", (req, res) => res.sendFile(req.query.f, { root: BASE }));
app.get("/b", (req, res) => cp.execFile("mostra", [req.query.v], () => {}));
app.get("/c", (req, res) => res.redirect(PAGINE[req.query.p] || "/"));
app.get("/d", async (req, res) => { const u = new URL("https://sito.it/v1"); u.searchParams.set("q", req.query.q); res.json(await fetch(u)); });
app.get("/e", (req, res) => { const v = req.query.v; if (!/^[-+*/ 0-9().]+$/.test(v)) return; res.json(new Function(`return (${v})`)()); });
app.get("/f", (req, res) => { const rel = path.relative(BASE, path.resolve(BASE, req.query.v)); if (rel.startsWith("..") || path.isAbsolute(rel)) return; res.sendFile(path.join(BASE, rel)); });
"""}, []),
}


def _sorgenti() -> dict[str, dict[str, str]]:
    """Ogni caso con i suoi file: le coppie (debole e giusto) e i file interi."""
    out = {}
    for nome, (debole, giusto, resto, _, _) in COPPIE.items():
        for quale, controllo in (("debole", debole), ("giusto", giusto)):
            out[f"{nome}: {quale}"] = {"a.js": (
                f'{TESTA}app.get("/x", async (req, res) => {{\n  const v = String(req.query.v);\n  {controllo}\n  {resto}\n}});\n')}
    return out | {nome: file for nome, (file, _) in INTERI.items()}


def _salvati() -> dict:
    return json.loads(ALBERI.read_text(encoding="utf-8"))


SORGENTI = _sorgenti()
SALVATI = _salvati() if ALBERI.is_file() else {}


def _leggi(cartella: Path) -> dict[str, dict]:
    """Gli alberi di tutti i casi, scritti da flow-js.mjs con il @babel/parser installato."""
    elenco, uscita, righe, nomi = cartella / "file.json", cartella / "alberi.jsonl", [], list(SORGENTI)
    for i, file in enumerate(SORGENTI.values()):
        for rel, testo in file.items():
            (cartella / str(i) / rel).parent.mkdir(parents=True, exist_ok=True)
            (cartella / str(i) / rel).write_text(testo, encoding="utf-8")
            righe.append([f"{i}/{rel}", str(cartella / str(i) / rel)])
    elenco.write_text(json.dumps(righe), encoding="utf-8")
    res = run([which("node") or "node", str(flow_js.SCRIPT), str(flow_js.parser_dir()), str(elenco), str(uscita)])
    assert res.returncode == 0, res.stderr
    out: dict[str, dict] = {nome: {"file": file, "alberi": {}} for nome, file in SORGENTI.items()}
    for riga in uscita.read_text(encoding="utf-8").splitlines():
        dati = json.loads(riga)
        assert not dati.get("e"), dati
        i, _, rel = dati["p"].partition("/")
        out[nomi[int(i)]]["alberi"][rel] = {**dati, "p": rel}
    return out


def _trova(nome: str) -> list:
    caso = SALVATI.get(nome)
    assert caso and caso["file"] == SORGENTI[nome], f"«{nome}» e' cambiato: rifare gli alberi (vedi l'inizio di questo file)"
    trovati, an = flow_js.analyze(caso["alberi"], flow_js.Resolver(caso["alberi"]))
    assert not (an.too_deep or an.too_long), nome
    return trovati


def _tipi(trovati) -> list[str]:
    return sorted({f.rule_id.removeprefix("external-to-") for f in trovati})


@pytest.mark.parametrize("nome", COPPIE)
def test_debole_si_segnala_e_dice_perche(nome):
    *_, tipo, perche = COPPIE[nome]
    trovati = [f for f in _trova(f"{nome}: debole") if f.rule_id == f"external-to-{tipo}"]
    assert trovati, nome
    assert perche in str(trovati[0].message), str(trovati[0].message)


@pytest.mark.parametrize("nome", COPPIE)
def test_giusto_non_si_segnala(nome):
    assert COPPIE[nome][3] not in _tipi(_trova(f"{nome}: giusto")), nome


@pytest.mark.parametrize("nome", INTERI)
def test_file_interi(nome):
    assert _tipi(_trova(nome)) == INTERI[nome][1], nome


def test_ogni_origine_del_tipo_dichiarato_e_segnalata():
    trovati = _trova("tipo dichiarato, dato non controllato")
    assert "quando il programma gira nessuno lo controlla" in str(trovati[0].message)


@pytest.mark.parametrize(("nome", "cwe"), [("modelli", "CWE-1336"), ("MongoDB", "CWE-943"), ("unione profonda", "CWE-1321")])
def test_cwe_dei_tipi_nuovi(nome, cwe):
    assert {f.cwe[0] for f in _trova(nome)} == {cwe}


def test_gli_alberi_salvati_sono_quelli_del_lettore(tmp_path, strumenti_veri):
    if not which("node") or flow_js.parser_version() is None:
        pytest.skip("Node.js o @babel/parser non installati (tcv setup --only flow-js)")
    assert _leggi(tmp_path) == SALVATI, "alberi vecchi: rifarli (vedi l'inizio di questo file)"


if __name__ == "__main__":
    import tempfile
    with tempfile.TemporaryDirectory() as t:
        nuovi = _leggi(Path(t))
    ALBERI.write_text("{\n" + ",\n".join(f"{json.dumps(k, ensure_ascii=False)}: {json.dumps(v, ensure_ascii=False, separators=(',', ':'))}"
                                         for k, v in nuovi.items()) + "\n}\n", encoding="utf-8", newline="\n")
    print(f"{ALBERI.name}: {len(nuovi)} casi", file=sys.stderr)
