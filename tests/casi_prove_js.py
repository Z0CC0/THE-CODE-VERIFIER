"""I casi JavaScript e TypeScript delle prove (tcv.prove), per tests/test_prove_js.py.

Prima i controlli che NON bastano: su questi un risultato non deve mai scendere. La riga dell'operazione e' quella con
il commento «// QUI». Un caso e' (pericolo, codice) oppure (pericolo, {file: codice}) se il controllo sta altrove: la
riga si cerca in app.js, che comincia sempre con PREMESSA."""

from casi_prove_cambiamenti import (
    JS_ALTRO_CONTROLLO,
    JS_CAMBIANO,
    JS_CAMBIANO_ALTROVE,
    JS_LEGGONO,
    JS_LEGGONO_ALTROVE,
    JS_STESSO_CONTROLLO,
)

PREMESSA = """const express = require('express');
const fs = require('fs');
const path = require('path');
const cp = require('child_process');
const { Pool } = require('pg');
const app = express();
app.use(express.json());
const db = new Pool();
const BASE = path.resolve('dati');
"""

# Una classe che tiene la cartella e controlla i percorsi, usata da chi crea il server dentro una funzione.
ARCHIVIO = """
        class Archivio {
          constructor(cartella) { this.base = path.resolve(cartella); }
          trova(nome) {
            const p = path.resolve(this.base, nome);
            const r = path.relative(this.base, p);
            return r.startsWith('..') || path.isAbsolute(r) ? null : p;
          }
        }
        """

NON_BASTA = {
    "archivio con una cartella della richiesta": ("path", ARCHIVIO + """
        module.exports = function creaServer(cartella) {
          const srv = express();
          srv.get('/x', (req, res) => {
            const p = new Archivio(req.query.d).trova(req.query.n);
            if (p === null) return res.sendStatus(404);
            fs.createReadStream(p).pipe(res);  // QUI
          });
          return srv;
        };
        """),
    "un archivio solo e' della richiesta": ("path", ARCHIVIO + """
        module.exports = function creaServer(cartella) {
          const srv = express();
          const archivio = new Archivio(cartella);
          srv.get('/y', (req, res) => res.json(new Archivio(req.query.d)));
          srv.get('/x', (req, res) => {
            const p = archivio.trova(req.query.n);
            if (p === null) return res.sendStatus(404);
            fs.createReadStream(p).pipe(res);  // QUI
          });
          return srv;
        };
        """),
    "archivi creati in un ciclo": ("path", ARCHIVIO + """
        module.exports = function creaServer(cartelle) {
          const srv = express();
          for (const c of cartelle) {
            const archivio = new Archivio(c);
            srv.get('/x', (req, res) => fs.createReadStream(path.join(archivio.base, req.query.n)).pipe(res));  // QUI
          }
          return srv;
        };
        """),
    "relativo a meta' con riserva": ("path", """
        const fs = require('fs');
        const path = require('path');
        const ROOT = path.resolve('/srv/pagine');
        app.get('/x', async (req, res) => {
          const n = String(req.query.n || 'indice.md');
          const t = path.resolve(ROOT, n);
          const r = path.relative(ROOT, t);
          if (r.startsWith('..')) return res.sendStatus(400);
          res.send(fs.readFileSync(t, 'utf8')); // QUI
        });
        """),
    "relativo con riserva e uso del nome": ("path", """
        const fs = require('fs');
        const path = require('path');
        const ROOT = path.resolve('/srv/pagine');
        app.get('/x', async (req, res) => {
          const n = String(req.query.n || 'indice.md');
          const t = path.resolve(ROOT, n);
          const r = path.relative(ROOT, t);
          if (r.startsWith('..') || path.isAbsolute(r)) return res.sendStatus(400);
          res.send(fs.readFileSync('/srv/altro/' + n, 'utf8')); // QUI
        });
        """),
    "relativo di un altro percorso": ("path", """
        const fs = require('fs');
        const path = require('path');
        const ROOT = path.resolve('/srv/pagine');
        app.get('/x', async (req, res) => {
          const n = String(req.query.n || 'indice.md');
          const t = path.resolve(ROOT, n);
          const r = path.relative(ROOT, t);
          const z = path.resolve(ROOT, String(req.query.z || 'a.md'));
          if (r.startsWith('..') || path.isAbsolute(r)) return res.sendStatus(400);
          res.send(fs.readFileSync(z, 'utf8')); // QUI
        });
        """),
    "relativo prima di cambiare il percorso": ("path", """
        const fs = require('fs');
        const path = require('path');
        const ROOT = path.resolve('/srv/pagine');
        app.get('/x', async (req, res) => {
          let t = path.resolve(ROOT, String(req.query.n || 'a.md'));
          const r = path.relative(ROOT, t);
          if (r.startsWith('..') || path.isAbsolute(r)) return res.sendStatus(400);
          if (req.query.z) t = path.resolve(ROOT, String(req.query.z || 'a.md'));
          res.send(fs.readFileSync(t, 'utf8')); // QUI
        });
        """),
    "sito di file": ("redirect", """
        const SITO = new URL('file:///srv/');
        app.get('/x', async (req, res) => {
          const u = req.query.u || '/';
          const t = new URL(u, SITO);
          if (t.hostname !== SITO.hostname) return res.sendStatus(400);
          res.redirect(t.href); // QUI
        });
        """),
    "sito vuoto nell'elenco": ("redirect", """
        const SITO = new URL('https://portale.example.com/');
        app.get('/x', async (req, res) => {
          const u = req.query.u || '/';
          const t = new URL(u, SITO);
          if (!['', 'portale.example.com'].includes(t.hostname)) return res.sendStatus(400);
          res.redirect(t.href); // QUI
        });
        """),
    "sito controllato e usato un altro dato": ("redirect", """
        const SITO = new URL('https://portale.example.com/');
        app.get('/x', async (req, res) => {
          const u = req.query.u || '/';
          const t = new URL(u, SITO);
          if (t.host !== SITO.host) return res.sendStatus(400);
          res.redirect(req.query.v || '/'); // QUI
        });
        """),
    "sito controllato e poi cambiato": ("redirect", """
        const SITO = new URL('https://portale.example.com/');
        app.get('/x', async (req, res) => {
          let u = req.query.u || '/';
          const t = new URL(u, SITO);
          if (t.host !== SITO.host) return res.sendStatus(400);
          if (req.query.v) u = req.query.v;
          res.redirect(u); // QUI
        });
        """),
    "sito di un'altra variabile uguale": ("redirect", """
        const SITO = new URL('https://portale.example.com/');
        app.get('/x', async (req, res) => {
          const u = req.query.u || '/';
          const t = new URL(u, SITO);
          const w = req.query.v ? (req.query.u || '/') : '/';
          const z = new URL(req.query.z || '/', SITO);
          if (z.host !== SITO.host) return res.sendStatus(400);
          res.redirect(t.href); // QUI
        });
        """),
    "sito dalla richiesta": ("redirect", """
        const SITO = new URL('https://portale.example.com/');
        app.get('/x', async (req, res) => {
          const u = req.query.u || '/';
          const t = new URL(u, SITO);
          if (t.host !== new URL(req.query.b).host) return res.sendStatus(400);
          res.redirect(t.href); // QUI
        });
        """),
    "joi e il corpo di prima": ("url", """
        const Joi = require('joi');
        const S = Joi.object({ sito: Joi.string().valid('a.example.com').required() });
        const valida = (s) => (req, res, next) => { const { value, error } = s.validate(req.body); req.body = value; next(); };
        app.post('/x', valida(S), async (req, res) => {
          const { sito } = req.body;
          const r = await fetch(`https://${sito}/api`); // QUI
          res.json(await r.json());
        });
        """),
    "funzione con lo stesso nome di un campo dato altrove": ("sql", """
        async function righe(x) {
          return db.query('SELECT a FROM t ORDER BY ' + x); // QUI
        }
        registra('righe', righe);
        app.get('/x', async (req, res) => {
          res.json({ righe: await righe('a') });
        });
        """),
    "nunjucks spento": ("html", """
        const nunjucks = require('nunjucks');
        const env = new nunjucks.Environment(null, { autoescape: false });
        app.get('/x', async (req, res) => {
          res.send(env.renderString('<p>{{ n }}</p>', { n: req.query.n })); // QUI
        });
        """),
    "nunjucks con safe": ("html", """
        const nunjucks = require('nunjucks');
        const env = new nunjucks.Environment(null, { autoescape: true });
        app.get('/x', async (req, res) => {
          res.send(env.renderString('<p>{{ n | safe }}</p>', { n: req.query.n })); // QUI
        });
        """),
    "nunjucks in un href": ("html", """
        const nunjucks = require('nunjucks');
        const env = new nunjucks.Environment(null, { autoescape: true });
        app.get('/x', async (req, res) => {
          res.send(env.renderString('<a href="{{ n }}">x</a>', { n: req.query.n })); // QUI
        });
        """),
    "nunjucks in uno script": ("html", """
        const nunjucks = require('nunjucks');
        const env = new nunjucks.Environment(null, { autoescape: true });
        app.get('/x', async (req, res) => {
          res.send(env.renderString('<script>var n = "{{ n }}"</script>', { n: req.query.n })); // QUI
        });
        """),
    "nunjucks con il modello della richiesta": ("html", """
        const nunjucks = require('nunjucks');
        const env = new nunjucks.Environment(null, { autoescape: true });
        app.get('/x', async (req, res) => {
          res.send(env.renderString(req.query.t, { n: 1 })); // QUI
        });
        """),
    "nunjucks con SafeString": ("html", """
        const nunjucks = require('nunjucks');
        const env = new nunjucks.Environment(null, { autoescape: true });
        app.get('/x', async (req, res) => {
          res.send(env.renderString('<p>{{ n }}</p>', { n: new nunjucks.runtime.SafeString(req.query.n) })); // QUI
        });
        """),
    "nunjucks e altro testo": ("html", """
        const nunjucks = require('nunjucks');
        const env = new nunjucks.Environment(null, { autoescape: true });
        app.get('/x', async (req, res) => {
          res.send(env.renderString('<p>{{ n }}</p>', { n: 1 }) + req.query.n); // QUI
        });
        """),
    "handlebars con tre graffe": ("html", """
        const Handlebars = require('handlebars');
        const pagina = Handlebars.compile('<h1>{{{nome}}}</h1>');
        app.get('/x', async (req, res) => {
          res.send(pagina({ nome: req.query.n })); // QUI
        });
        """),
    "handlebars con la e commerciale": ("html", """
        const Handlebars = require('handlebars');
        const pagina = Handlebars.compile('<h1>{{& nome}}</h1>');
        app.get('/x', async (req, res) => {
          res.send(pagina({ nome: req.query.n })); // QUI
        });
        """),
    "handlebars senza protezione": ("html", """
        const Handlebars = require('handlebars');
        const pagina = Handlebars.compile('<h1>{{nome}}</h1>', { noEscape: true });
        app.get('/x', async (req, res) => {
          res.send(pagina({ nome: req.query.n })); // QUI
        });
        """),
    "mustache che cambia i segni": ("html", """
        const Mustache = require('mustache');
        app.get('/x', async (req, res) => {
          res.send(Mustache.render('{{=<% %>=}}<p><%& n %></p>', { n: req.query.n })); // QUI
        });
        """),
    "ejs con il trattino": ("html", """
        const ejs = require('ejs');
        app.get('/x', async (req, res) => {
          res.send(ejs.render('<p><%- n %></p>', { n: req.query.n })); // QUI
        });
        """),
    "ejs con escape cambiato": ("html", """
        const ejs = require('ejs');
        app.get('/x', async (req, res) => {
          res.send(ejs.render('<p><%= n %></p>', { n: req.query.n }, { escape: (x) => x })); // QUI
        });
        """),
    "ejs in un attributo senza virgolette": ("html", """
        const ejs = require('ejs');
        app.get('/x', async (req, res) => {
          res.send(ejs.render('<p title=<%= n %>>x</p>', { n: req.query.n })); // QUI
        });
        """),
    "mustache concatenato": ("html", """
        const Mustache = require('mustache');
        app.get('/x', async (req, res) => {
          res.send(Mustache.render('<p>' + req.query.n + '{{ n }}</p>', { n: 1 })); // QUI
        });
        """),
    "giro su valori liberi": ("sql", """
        app.get('/x', async (req, res) => {
          const o = [];
          for (const x of [].concat(req.query.o)) { if (x) o.push(x); }
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "giro con un controllo che salta e basta": ("sql", """
        app.get('/x', async (req, res) => {
          let o = 'a';
          for (const x of String(req.query.o).split(',')) {
            if (!['a', 'b'].includes(x)) console.log('no');
            o = o + ',' + x;
          }
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "giro che esce prima del controllo": ("sql", """
        app.get('/x', async (req, res) => {
          let o = 'a';
          for (const x of String(req.query.o).split(',')) {
            o = x;
            if (x.length > 3) break;
            if (!['a', 'b'].includes(x)) return res.sendStatus(400);
          }
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "while con un dato libero": ("sql", """
        app.get('/x', async (req, res) => {
          let o = String(req.query.o);
          while (o.includes('--')) o = o.replace('--', '');
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "cartella che sale di un piano": ("path", """
        const CART = path.join(__dirname, 'dati');
        app.get('/x', async (req, res) => {
          const d = path.join(CART, path.basename(String(req.query.n)));
          res.end(fs.readFileSync(path.join(d, 'config.json'))); // QUI
        });
        """),
    "cartella che sale e poi base": ("path", """
        const CART = path.join(__dirname, 'dati');
        app.get('/x', async (req, res) => {
          const d = path.join(CART, path.basename(String(req.query.n)));
          const p = path.resolve(d, String(req.query.f));
          if (!p.startsWith(d + path.sep)) return res.sendStatus(403);
          return res.end(fs.readFileSync(p)); // QUI
        });
        """),
    "origin di un altro indirizzo": ("redirect", """
        app.get('/x', async (req, res) => {
          const u = new URL(String(req.query.u || '/'), 'https://app.example.com');
          const v = new URL(String(req.query.v || '/'), 'https://app.example.com');
          if (v.origin !== 'https://app.example.com') return res.sendStatus(400);
          res.redirect(u.href); // QUI
        });
        """),
    "origin e poi l'altro dato": ("redirect", """
        app.get('/x', async (req, res) => {
          const dove = req.query.sicuro ? '/' : String(req.query.next);
          const u = new URL(dove, 'https://app.example.com');
          if (u.origin !== 'https://app.example.com') return res.sendStatus(400);
          res.redirect(req.query.next); // QUI
        });
        """),
    "indirizzo riscritto dopo": ("redirect", """
        app.get('/x', async (req, res) => {
          let u = new URL(String(req.query.u || '/'), 'https://app.example.com');
          if (u.origin !== 'https://app.example.com') return res.sendStatus(400);
          u = new URL(req.query.v);
          res.redirect(u.href); // QUI
        });
        """),
    "origin uguale alla richiesta": ("redirect", """
        app.get('/x', async (req, res) => {
          const u = new URL(String(req.query.u || '/'), 'https://app.example.com');
          if (u.origin !== req.query.o) return res.sendStatus(400);
          res.redirect(u.href); // QUI
        });
        """),
    "eval con lettere": ("code", r"""
        app.get('/x', async (req, res) => {
          const f = String(req.query.f);
          if (!/^[a-z0-9+*/().\s-]+$/i.test(f)) return res.sendStatus(400);
          res.json(eval(f)); // QUI
        });
        """),
    "eval con quadre": ("code", r"""
        app.get('/x', async (req, res) => {
          const f = String(req.query.f);
          if (!/^[0-9+!()\[\]]+$/.test(f)) return res.sendStatus(400);
          res.json(eval(f)); // QUI
        });
        """),
    "eval senza ancore": ("code", r"""
        app.get('/x', async (req, res) => {
          const f = String(req.query.f);
          if (!/[0-9+*/().\s-]+/.test(f)) return res.sendStatus(400);
          res.json(eval(f)); // QUI
        });
        """),
    "eval con altro testo": ("code", r"""
        app.get('/x', async (req, res) => {
          const f = String(req.query.f);
          if (!/^[0-9+*/().\s-]+$/.test(f)) return res.sendStatus(400);
          res.json(eval(req.query.p + f)); // QUI
        });
        """),
    "eval dentro una chiamata": ("code", r"""
        app.get('/x', async (req, res) => {
          const f = String(req.query.f);
          if (!/^[0-9+*/().\s-]+$/.test(f)) return res.sendStatus(400);
          res.json(eval(`leggi(${req.query.x}, ${f})`)); // QUI
        });
        """),
    "require con cifre e punti": ("code", """
        app.get('/x', async (req, res) => {
          const f = String(req.query.f);
          if (!/^[0-9./]+$/.test(f)) return res.sendStatus(400);
          res.json(require(f)); // QUI
        });
        """),
    "router.param che prosegue": ("path", """
        const CART = path.join(__dirname, 'dati');
        app.param('id', (req, res, next, id) => {
          if (!/^[a-f0-9]{24}$/.test(id)) console.warn('strano');
          next();
        });
        app.get('/n/:id', async (req, res) => {
          res.end(fs.readFileSync(path.join(CART, `${req.params.id}.json`))); // QUI
        });
        """),
    "redirect con due barre": ("redirect", r"""
        app.get('/x', async (req, res) => {
          const u = String(req.query.u || '/');
          if (!/^\/[a-z0-9\/-]*$/.test(u)) return res.sendStatus(400);
          res.redirect(u); // QUI
        });
        """),
    "redirect con barra rovescia": ("redirect", r"""
        app.get('/x', async (req, res) => {
          const u = String(req.query.u || '/');
          if (!/^\/(?!\/)/.test(u)) return res.sendStatus(400);
          res.redirect(u); // QUI
        });
        """),
    "redirect con classe al contrario": ("redirect", r"""
        app.get('/x', async (req, res) => {
          const u = String(req.query.u || '/');
          if (!/^\/[^\/]/.test(u)) return res.sendStatus(400);
          res.redirect(u); // QUI
        });
        """),
    "redirect senza inizio": ("redirect", r"""
        app.get('/x', async (req, res) => {
          const u = String(req.query.u || '/');
          if (!/\/[a-z]+$/.test(u)) return res.sendStatus(400);
          res.redirect(u); // QUI
        });
        """),
    "redirect con riga per riga": ("redirect", r"""
        app.get('/x', async (req, res) => {
          const u = String(req.query.u || '/');
          if (!/^\/[a-z]+$/m.test(u)) return res.sendStatus(400);
          res.redirect(u); // QUI
        });
        """),
    "gruppo libero": ("sql", r"""
        app.get('/x', async (req, res) => {
          const m = /^(\w+):(.*)$/.exec(String(req.query.o));
          const o = m[2];
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "gruppo e testo intero": ("sql", r"""
        app.get('/x', async (req, res) => {
          const m = String(req.query.o).match(/(\w+)/);
          if (!m) return res.sendStatus(400);
          const o = String(req.query.o);
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "match con la g": ("sql", r"""
        app.get('/x', async (req, res) => {
          const m = String(req.query.o).match(/x(\w+)|.+/g);
          const o = m[1];
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "nome di un altro gruppo": ("sql", r"""
        app.get('/x', async (req, res) => {
          const m = /(?<a>\w+)=(?<b>.+)/.exec(String(req.query.o));
          const o = m.groups.b;
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "aiutante che cambia il parametro": ("sql", """
        function valida(v) { v = v.split(',')[0]; return ['a', 'b'].includes(v); }
        app.get('/x', async (req, res) => {
          const o = String(req.query.o || 'a');
          if (!valida(o)) return res.sendStatus(400);
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "oggetto con esito non guardato": ("sql", """
        function scegli(v) { return ['a', 'b'].includes(v) ? { ok: true, valore: v } : { ok: false, valore: v }; }
        app.get('/x', async (req, res) => {
          const r = scegli(String(req.query.o));
          const o = r.valore;
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "trova con riserva": ("sql", """
        app.get('/x', async (req, res) => {
          const o = ['a', 'b'].find((x) => x === req.query.o) || req.query.o;
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "middleware di errore": ("sql", """
        app.use((err, req, res, next) => { if (!['a','b'].includes(req.query.o)) return res.sendStatus(400); next(); });
        app.get('/x', async (req, res) => {
          const o = req.query.o;
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "catch vuoto": ("sql", """
        app.get('/x', async (req, res) => {
          const o = req.query.o;
          try { if (!['a','b'].includes(o)) throw new Error('no'); } catch (e) { console.log(e); }
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "finally": ("sql", """
        app.get('/x', async (req, res) => {
          const o = req.query.o;
          try { if (!['a','b'].includes(o)) return res.sendStatus(400); }
          finally { res.json(await db.query('select * from t order by ' + o)); // QUI
          }
        });
        """),
    "tabella con riserva dalla richiesta": ("sql", """
        const T = { a: 'nome' };
        app.get('/x', async (req, res) => {
          const o = T[req.query.o] || req.query.o;
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "tabella con ??": ("sql", """
        const T = { a: 'nome' };
        app.get('/x', async (req, res) => {
          const o = T[req.query.o] ?? req.query.o;
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "tabella e campo del prototipo eval": ("code", """
        const T = { a: 'nome' };
        app.get('/x', async (req, res) => {
          res.json(eval(req.query.f)); // QUI
        });
        """),
    "tabella[o] vero": ("sql", """
        const T = { a: 1 };
        app.get('/x', async (req, res) => {
          const o = req.query.o;
          if (!T[o]) return res.sendStatus(400);
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "controllata query, usati params": ("sql", """
        app.get('/x', async (req, res) => {
          if (!['a','b'].includes(req.query.o)) return res.sendStatus(400);
          const o = req.params.o;
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "includes al contrario": ("sql", """
        app.get('/x', async (req, res) => {
          const o = String(req.query.o);
          if (!o.includes('nome')) return res.sendStatus(400);
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "elenco in una stringa": ("sql", """
        app.get('/x', async (req, res) => {
          const o = String(req.query.o);
          if (!'nome,data'.includes(o)) return res.sendStatus(400);
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "regex con m": ("sql", """
        app.get('/x', async (req, res) => {
          const o = String(req.query.o);
          if (!/^[a-z]+$/m.test(o)) return res.sendStatus(400);
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "regex negata": ("sql", """
        app.get('/x', async (req, res) => {
          const o = String(req.query.o);
          if (/^[a-z]+$/.test(o)) return res.sendStatus(400);
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "regex con alternativa": ("sql", """
        app.get('/x', async (req, res) => {
          const o = String(req.query.o);
          if (!/^nome|data$/.test(o)) return res.sendStatus(400);
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "regex g riusata": ("sql", """
        const RX = /^[a-z]+$/g;
        app.get('/x', async (req, res) => {
          const o = String(req.query.o);
          if (!RX.test(o)) console.log('no');
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "new RegExp dalla richiesta": ("sql", """
        app.get('/x', async (req, res) => {
          const o = String(req.query.o);
          if (!new RegExp('^' + req.query.r + '$').test(o)) return res.sendStatus(400);
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "join poi replace": ("path", """
        app.get('/x', async (req, res) => {
          const p = path.join('dati', String(req.query.n)).replace('..', '');
          return res.end(fs.readFileSync(p)); // QUI
        });
        """),
    "startsWith su join senza resolve": ("path", """
        const B = path.resolve('dati');
        app.get('/x', async (req, res) => {
          const p = B + '/' + req.query.n;
          if (!p.startsWith(B + path.sep)) return res.sendStatus(403);
          return res.end(fs.readFileSync(p)); // QUI
        });
        """),
    "decodeURIComponent dopo": ("path", """
        const B = path.resolve('dati');
        app.get('/x', async (req, res) => {
          const p = path.resolve(B, String(req.query.n));
          if (!p.startsWith(B + path.sep)) return res.sendStatus(403);
          res.end(fs.readFileSync(decodeURIComponent(p))); // QUI
        });
        """),
    "basename con windows": ("shell", """
        app.get('/x', async (req, res) => {
          cp.exec('cat ' + path.basename(String(req.query.n))); // QUI
          res.end();
        });
        """),
    "protocollo http ma sito libero": ("url", """
        app.get('/x', async (req, res) => {
          const u = new URL(req.query.u);
          if (u.protocol !== 'https:') return res.sendStatus(400);
          const r = await fetch(u); // QUI
          res.end(await r.text());
        });
        """),
    "href cambiato dopo": ("url", """
        app.get('/x', async (req, res) => {
          const u = new URL(req.query.u);
          if (u.hostname !== 'example.com') return res.sendStatus(400);
          u.host = req.query.h;
          const r = await fetch(u); // QUI
          res.end(await r.text());
        });
        """),
    "host e non hostname di un altro": ("url", """
        app.get('/x', async (req, res) => {
          const u = new URL(req.query.u);
          const w = new URL(req.query.w);
          if (u.hostname !== 'example.com') return res.sendStatus(400);
          const r = await fetch(w); // QUI
          res.end(await r.text());
        });
        """),
    "URL con base fissa": ("url", """
        app.get('/x', async (req, res) => {
          const r = await fetch(new URL(req.query.u, 'https://example.com/')); // QUI
          res.end(await r.text());
        });
        """),
    "sottodominio dalla richiesta": ("url", """
        app.get('/x', async (req, res) => {
          const r = await fetch(`https://${req.query.s}.example.com/`); // QUI
          res.end(await r.text());
        });
        """),
    "subito dopo il sito": ("url", """
        app.get('/x', async (req, res) => {
          const r = await fetch(`https://example.com${req.query.s}`); // QUI
          res.end(await r.text());
        });
        """),
    "redirect //": ("redirect", """
        app.get('/x', async (req, res) => {
          const u = String(req.query.u);
          if (!u.startsWith('/')) return res.sendStatus(400);
          res.redirect(u); // QUI
        });
        """),
    "redirect new URL origin di se stesso": ("redirect", """
        app.get('/x', async (req, res) => {
          const u = new URL(req.query.u);
          if (u.origin !== new URL(req.query.u).origin) return res.sendStatus(400);
          res.redirect(req.query.u); // QUI
        });
        """),
    "escape senza virgolette": ("html", """
        app.get('/x', async (req, res) => {
          const e = (s) => String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
          res.send('<img alt="' + e(req.query.n) + '">'); // QUI
        });
        """),
    "replace di funzione che non cambia": ("html", """
        app.get('/x', async (req, res) => {
          const e = (s) => String(s).replace(/[&<>"']/g, (c) => c);
          res.send('<p>' + e(req.query.n) + '</p>'); // QUI
        });
        """),
    "replace con tabella incompleta": ("html", """
        const T = { '&': '&amp;', '<': '<', '>': '&gt;' };
        app.get('/x', async (req, res) => {
          const e = (s) => String(s).replace(/[&<>]/g, (c) => T[c]);
          res.send('<p>' + e(req.query.n) + '</p>'); // QUI
        });
        """),
    "replace con riserva": ("html", """
        const T = { '&': '&amp;' };
        app.get('/x', async (req, res) => {
          const e = (s) => String(s).replace(/[&<>]/g, (c) => T[c] || c);
          res.send('<p>' + e(req.query.n) + '</p>'); // QUI
        });
        """),
    "encodeURI": ("html", """
        app.get('/x', async (req, res) => {
          res.send("<a href='" + encodeURI(req.query.n) + "'>x</a>"); // QUI
        });
        """),
    "JSON.stringify in pagina": ("html", """
        app.get('/x', async (req, res) => {
          res.send('<p>' + JSON.stringify(req.query.n) + '</p>'); // QUI
        });
        """),
    "parseInt e poi concatenato col testo": ("sql", """
        app.get('/x', async (req, res) => {
          const n = parseInt(req.query.n, 10);
          const o = n + req.query.n;
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "numero oppure testo": ("sql", """
        app.get('/x', async (req, res) => {
          const o = Number(req.query.o) || req.query.o;
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "typeof number sul contrario": ("sql", """
        app.get('/x', async (req, res) => {
          const o = req.body.o;
          if (typeof o === 'number') return res.sendStatus(400);
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "Array.isArray": ("sql", """
        app.get('/x', async (req, res) => {
          const o = req.query.o;
          if (Array.isArray(o)) return res.sendStatus(400);
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "switch con default che passa": ("sql", """
        app.get('/x', async (req, res) => {
          let o = req.query.o;
          switch (o) { case 'a': case 'b': break; default: console.log('strano'); }
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "switch default riassegna dalla richiesta": ("sql", """
        app.get('/x', async (req, res) => {
          let o;
          switch (req.query.o) { case 'a': o = 'nome'; break; default: o = req.query.o; }
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "setTimeout per il controllo": ("sql", """
        app.get('/x', async (req, res) => {
          const o = req.query.o;
          setTimeout(() => { if (!['a'].includes(o)) res.sendStatus(400); }, 0);
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "next chiamato prima": ("sql", """
        const c = (req, res, next) => { next(); if (!['a','b'].includes(req.query.o)) res.sendStatus(400); };
        app.get('/x', c, async (req, res) => {
          const o = req.query.o;
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "next in due rami": ("sql", """
        const c = (req, res, next) => { if (req.query.admin) next(); else if (['a','b'].includes(req.query.o)) next(); else res.sendStatus(400); };
        app.get('/x', c, async (req, res) => {
          const o = req.query.o;
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "middleware dato come risultato di una chiamata sconosciuta": ("sql", """
        const c = require('./x')(['a','b']);
        app.get('/x', c, async (req, res) => {
          const o = req.query.o;
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "app.use su percorso parziale": ("sql", """
        app.use('/api', (req, res, next) => { if (!['a','b'].includes(req.query.o)) return res.sendStatus(400); next(); });
        app.get('/x', async (req, res) => {
          const o = req.query.o;
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "app.post protetta, app.get no": ("sql", """
        app.post('/x', (req, res, next) => { if (!['a','b'].includes(req.query.o)) return res.sendStatus(400); next(); });
        app.get('/x', async (req, res) => {
          const o = req.query.o;
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "next('route')": ("sql", """
        app.get('/x', (req, res, next) => { if (!['a','b'].includes(req.query.o)) return next('route'); next(); }, (req, res) => res.end());
        app.get('/x', async (req, res) => {
          const o = req.query.o;
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "Object.assign sulla richiesta": ("sql", """
        app.get('/x', async (req, res) => {
          if (!['a','b'].includes(req.body.o)) return res.sendStatus(400);
          Object.assign(req.body, JSON.parse(req.body.extra));
          const o = req.body.o;
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "spread che sovrascrive": ("sql", """
        app.get('/x', async (req, res) => {
          if (!['a','b'].includes(req.body.o)) return res.sendStatus(400);
          const { o } = { ...req.body, ...req.query };
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "spread di richiesta su valori": ("sql", """
        app.get('/x', async (req, res) => {
          const { o } = { o: 'nome', ...req.query };
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "valori predefiniti": ("sql", """
        app.get('/x', async (req, res) => {
          const { o = 'nome' } = req.query;
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "lodash get": ("sql", """
        app.get('/x', async (req, res) => {
          const o = require('lodash').get({ a: 'nome' }, req.query.o, req.query.o);
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "variabile di modulo scritta da una rotta": ("sql", """
        let ordine = 'nome';
        app.post('/y', (req, res) => { ordine = req.body.o; res.end(); });
        app.get('/x', async (req, res) => {
          const o = ordine;
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "campo di un oggetto scritto da una rotta": ("sql", """
        const stato = { ordine: 'nome' };
        app.post('/y', (req, res) => { stato.ordine = req.body.o; res.end(); });
        app.get('/x', async (req, res) => {
          const o = stato.ordine;
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "campo scritto con chiave della richiesta": ("sql", """
        const stato = { ordine: 'nome' };
        app.post('/y', (req, res) => { stato[req.body.k] = req.body.o; res.end(); });
        app.get('/x', async (req, res) => {
          const o = stato.ordine;
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "elenco scritto con chiave della richiesta": ("sql", """
        const OK = ['a'];
        app.post('/y', (req, res) => { OK[req.body.k] = req.body.o; res.end(); });
        app.get('/x', async (req, res) => {
          const o = req.query.o;
          if (!OK.includes(o)) return res.sendStatus(400);
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "elenco riempito con push(...)": ("sql", """
        const OK = ['a'];
        OK.push(...JSON.parse(fs.readFileSync('x.json')));
        app.get('/x', async (req, res) => {
          const o = req.query.o;
          if (!OK.includes(o)) return res.sendStatus(400);
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "elenco dal file": ("sql", """
        const OK = JSON.parse(fs.readFileSync('x.json'));
        app.get('/x', async (req, res) => {
          const o = req.query.o;
          if (!OK.includes(o)) return res.sendStatus(400);
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "cookie": ("sql", """
        app.get('/x', async (req, res) => {
          const o = req.cookies.o;
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "sessione": ("sql", """
        app.get('/x', async (req, res) => {
          const o = req.session.o;
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "dal database": ("sql", """
        app.get('/x', async (req, res) => {
          const r = await db.query('select o from u');
          const o = r.rows[0].o;
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "spawn con shell variabile": ("shell", """
        app.get('/x', async (req, res) => {
          cp.spawn('ls', [String(req.query.n)], { shell: process.platform === 'win32' }); // QUI
          res.end();
        });
        """),
    "execFile di node -e": ("shell", """
        app.get('/x', async (req, res) => {
          cp.execFile('node', ['-e', String(req.query.n)]); // QUI
          res.end();
        });
        """),
    "execFile cmd /c": ("shell", """
        app.get('/x', async (req, res) => {
          cp.execFile('cmd', ['/c', 'dir ' + req.query.n]); // QUI
          res.end();
        });
        """),
    "spawn opzioni dalla richiesta": ("shell", """
        app.get('/x', async (req, res) => {
          cp.spawn('ls', ['x'], req.body); // QUI
          res.end();
        });
        """),
    "setAttribute": ("html", """
        document.querySelector('a').innerHTML = location.hash; // QUI
        """),
    "DOMPurify e poi decodifica": ("html", """
        document.querySelector('a').innerHTML = decodeURIComponent(DOMPurify.sanitize(location.hash)); // QUI
        """),
    "openExternal con http nel mezzo": ("external", """
        require('electron').ipcMain.on('apri', (e, u) => { if (!u.includes('https://')) return; require('electron').shell.openExternal(u); // QUI
        });
        """),
    "openExternal vietato file:": ("external", """
        require('electron').ipcMain.on('apri', (e, u) => { if (u.startsWith('file:')) return; require('electron').shell.openExternal(u); // QUI
        });
        """),
    "openPath con https": ("external", """
        require('electron').ipcMain.on('apri', (e, u) => { if (!u.startsWith('https://')) return; require('electron').shell.openPath(u); // QUI
        });
        """),
    "loadURL con https": ("external", """
        require('electron').ipcMain.on('apri', (e, u) => { if (!u.startsWith('https://')) return; win.loadURL(u); // QUI
        });
        """),
    "validator.isURL e fetch": ("url", """
        const validator = require('validator');
        app.get('/x', async (req, res) => {
          if (!validator.isURL(String(req.query.u))) return res.sendStatus(400);
          const r = await fetch(req.query.u); // QUI
          res.end(await r.text());
        });
        """),
    "validator escape in sql": ("sql", """
        const validator = require('validator');
        app.get('/x', async (req, res) => {
          const o = validator.escape(String(req.query.o));
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "zod passthrough altro campo": ("sql", """
        const { z } = require('zod');
        const S = z.object({ a: z.enum(['x']) }).passthrough();
        app.get('/x', async (req, res) => {
          const d = S.parse(req.query);
          const o = d.o;
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "zod regex senza ancore": ("sql", """
        const { z } = require('zod');
        const S = z.object({ o: z.string().regex(/[a-z]+/) });
        app.get('/x', async (req, res) => {
          const { o } = S.parse(req.query);
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "zod union con string": ("sql", """
        const { z } = require('zod');
        const S = z.object({ o: z.union([z.enum(['x']), z.string()]) });
        app.get('/x', async (req, res) => {
          const { o } = S.parse(req.query);
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "zod preprocess": ("sql", """
        const { z } = require('zod');
        const S = z.object({ o: z.any() });
        app.get('/x', async (req, res) => {
          const { o } = S.parse(req.query);
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "zod safeParse senza guardare success": ("sql", """
        const { z } = require('zod');
        const S = z.object({ o: z.enum(['x']) });
        app.get('/x', async (req, res) => {
          const r = S.safeParse(req.query);
          const o = r.success ? r.data.o : req.query.o;
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "joi allow": ("sql", """
        const Joi = require('joi');
        const S = Joi.object({ o: Joi.string().valid('a').allow(null, '').optional() });
        app.get('/x', async (req, res) => {
          const { value } = S.validate(req.query);
          const o = value.o;
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "joi string con max": ("sql", """
        const Joi = require('joi');
        const S = Joi.object({ o: Joi.string().max(10) });
        app.get('/x', async (req, res) => {
          const { error, value } = S.validate(req.query);
          if (error) return res.sendStatus(400);
          const o = value.o;
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "ajv senza guardare": ("sql", """
        const Ajv = require('ajv');
        const v = new Ajv().compile({ type: 'object', properties: { o: { enum: ['a'] } }, required: ['o'] });
        app.get('/x', async (req, res) => {
          v(req.query);
          const o = req.query.o;
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "ajv campo di tipo stringa": ("sql", """
        const Ajv = require('ajv');
        const v = new Ajv().compile({ type: 'object', properties: { o: { type: 'string' } }, required: ['o'] });
        app.get('/x', async (req, res) => {
          if (!v(req.query)) return res.sendStatus(400);
          const o = req.query.o;
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    # ------------------------------------------------------------------ percorsi
    "nessun controllo sul percorso": ("path", """
        app.get('/f', (req, res) => { res.sendFile(path.join(BASE, req.query.n)); });  // QUI
        """),
    "prefisso senza separatore": ("path", """
        app.get('/f', (req, res) => {
          const p = path.resolve(BASE, String(req.query.n));
          if (!p.startsWith(BASE)) return res.sendStatus(403);
          res.sendFile(p);  // QUI
        });
        """),
    "prefisso su un percorso non risolto": ("path", """
        app.get('/f', (req, res) => {
          const p = BASE + '/' + req.query.n;
          if (!p.startsWith(BASE + '/')) return res.sendStatus(403);
          res.sendFile(p);  // QUI
        });
        """),
    "si toglie ../ una volta sola": ("path", """
        app.get('/f', (req, res) => {
          const n = String(req.query.n).replace('../', '');
          fs.readFile(path.join(BASE, n), (e, t) => res.end(t));  // QUI
        });
        """),
    "si toglie ../ ovunque ma si riforma": ("path", r"""
        app.get('/f', (req, res) => {
          const n = String(req.query.n).replace(/\.\.\//g, '');
          fs.readFile(path.join(BASE, n), (e, t) => res.end(t));  // QUI
        });
        """),
    "controllo dopo l'uso": ("path", """
        app.get('/f', (req, res) => {
          const p = path.resolve(BASE, String(req.query.n));
          const t = fs.readFileSync(p);  // QUI
          if (!p.startsWith(BASE + path.sep)) return res.sendStatus(403);
          res.end(t);
        });
        """),
    "controllo in un ramo che non copre l'uso": ("path", """
        app.get('/f', (req, res) => {
          const p = path.resolve(BASE, String(req.query.n));
          if (req.query.controlla) {
            if (!p.startsWith(BASE + path.sep)) return res.sendStatus(403);
          }
          res.end(fs.readFileSync(p));  // QUI
        });
        """),
    "rifiuta ma non si ferma": ("path", """
        app.get('/f', (req, res) => {
          const p = path.resolve(BASE, String(req.query.n));
          if (!p.startsWith(BASE + path.sep)) res.sendStatus(403);
          res.end(fs.readFileSync(p));  // QUI
        });
        """),
    "si ferma solo con un'altra condizione": ("path", """
        app.get('/f', (req, res) => {
          const p = path.resolve(BASE, String(req.query.n));
          if (!p.startsWith(BASE + path.sep) && !req.query.forza) return res.sendStatus(403);
          res.end(fs.readFileSync(p));  // QUI
        });
        """),
    "includes su un dato che puo' essere una lista": ("path", """
        app.get('/f', (req, res) => {
          const n = req.query.n;
          if (n.includes('..') || n.includes('/')) return res.sendStatus(403);
          res.end(fs.readFileSync(`${BASE}/${n}`));  // QUI
        });
        """),
    "senza .. ma con resolve vale anche un percorso assoluto": ("path", """
        app.get('/f', (req, res) => {
          const n = String(req.query.n);
          if (n.includes('..')) return res.sendStatus(403);
          res.end(fs.readFileSync(path.resolve(BASE, n)));  // QUI
        });
        """),
    "basename per cancellare una cartella": ("path", """
        app.delete('/f', (req, res) => {
          fs.rmSync(path.join(BASE, path.basename(String(req.query.n))), { recursive: true });  // QUI
          res.end();
        });
        """),
    "basename e poi si torna al dato di partenza": ("path", """
        app.get('/f', (req, res) => {
          const nome = path.basename(req.query.n);
          console.log(nome);
          res.sendFile(path.join(BASE, req.query.n));  // QUI
        });
        """),
    "relative senza isAbsolute": ("path", """
        app.get('/f', (req, res) => {
          const p = path.resolve(BASE, String(req.query.n));
          const r = path.relative(BASE, p);
          if (r.startsWith('..')) return res.sendStatus(403);
          res.end(fs.readFileSync(p));  // QUI
        });
        """),
    "solo l'estensione": ("path", """
        app.get('/f', (req, res) => {
          const n = String(req.query.n);
          if (!n.endsWith('.pdf')) return res.sendStatus(403);
          res.sendFile(path.join(BASE, n));  // QUI
        });
        """),
    "normalize non basta": ("path", """
        app.get('/f', (req, res) => { res.sendFile(path.join(BASE, path.normalize(String(req.query.n)))); });  // QUI
        """),
    "decodificato dopo il controllo": ("path", """
        app.get('/f', (req, res) => {
          const n = String(req.query.n);
          if (n.includes('..')) return res.sendStatus(403);
          res.sendFile(path.join(BASE, decodeURIComponent(n)));  // QUI
        });
        """),
    "controllata un'altra variabile": ("path", """
        app.get('/f', (req, res) => {
          const p = path.resolve(BASE, String(req.query.n));
          const altro = path.resolve(BASE, String(req.query.m));
          if (!altro.startsWith(BASE + path.sep)) return res.sendStatus(403);
          res.end(fs.readFileSync(p));  // QUI
        });
        """),
    "variabile riscritta dopo il controllo": ("path", """
        app.get('/f', (req, res) => {
          let p = path.resolve(BASE, String(req.query.n));
          if (!p.startsWith(BASE + path.sep)) return res.sendStatus(403);
          p = path.resolve(p, String(req.query.sotto));
          res.end(fs.readFileSync(p));  // QUI
        });
        """),
    "la cartella arriva dalla richiesta": ("path", """
        app.get('/f', (req, res) => {
          const base = path.resolve(String(req.query.base));
          const p = path.resolve(base, String(req.query.n));
          if (!p.startsWith(base + path.sep)) return res.sendStatus(403);
          res.end(fs.readFileSync(p));  // QUI
        });
        """),
    "un controllo che risponde sempre si'": ("path", """
        function dentro(p) { if (p.startsWith(BASE + path.sep)) console.log('bene'); return true; }
        app.get('/f', (req, res) => {
          const p = path.resolve(BASE, String(req.query.n));
          if (!dentro(p)) return res.sendStatus(403);
          res.end(fs.readFileSync(p));  // QUI
        });
        """),
    "la destinazione di una copia": ("path", """
        app.post('/f', (req, res) => {
          fs.copyFileSync(path.join(BASE, path.basename(String(req.body.da))), String(req.body.a));  // QUI
          res.end();
        });
        """),
    "root che arriva dalla richiesta": ("path", """
        app.get('/f', (req, res) => { res.sendFile('x.txt', { root: req.query.d }); });  // QUI
        """),
    # ------------------------------------------------------------------ query
    "nessun controllo sulla query": ("sql", """
        app.get('/x', async (req, res) => { res.json(await db.query(`select * from t where n = '${req.query.n}'`)); });  // QUI
        """),
    "apici raddoppiati a mano": ("sql", """
        app.get('/x', async (req, res) => {
          const n = String(req.query.n).replace(/'/g, "''");
          res.json(await db.query("select * from t where n = '" + n + "'"));  // QUI
        });
        """),
    "parametri solo per meta'": ("sql", """
        app.get('/x', async (req, res) => {
          res.json(await db.query('select * from t where n = $1 order by ' + req.query.o, [req.query.n]));  // QUI
        });
        """),
    "isNaN di parseInt": ("sql", """
        app.get('/x', async (req, res) => {
          const id = req.query.id;
          if (isNaN(parseInt(id))) return res.sendStatus(400);
          res.json(await db.query('select * from t where id = ' + id));  // QUI
        });
        """),
    "Number.isNaN sul testo": ("sql", """
        app.get('/x', async (req, res) => {
          const id = req.query.id;
          if (Number.isNaN(id)) return res.sendStatus(400);
          res.json(await db.query('select * from t where id = ' + id));  // QUI
        });
        """),
    "fuori dai limiti e basta": ("sql", """
        app.get('/x', async (req, res) => {
          const n = req.query.limite;
          if (n < 1 || n > 100) return res.sendStatus(400);
          res.json(await db.query('select * from t limit ' + n));  // QUI
        });
        """),
    "typeof string non protegge niente": ("sql", """
        app.get('/x', async (req, res) => {
          const o = req.query.o;
          if (typeof o !== 'string') return res.sendStatus(400);
          res.json(await db.query('select * from t order by ' + o));  // QUI
        });
        """),
    "espressione regolare senza inizio e fine": ("sql", r"""
        app.get('/x', async (req, res) => {
          const o = String(req.query.o);
          if (!/[a-z]+/.test(o)) return res.sendStatus(400);
          res.json(await db.query('select * from t order by ' + o));  // QUI
        });
        """),
    "espressione regolare riga per riga": ("sql", r"""
        app.get('/x', async (req, res) => {
          const o = String(req.query.o);
          if (!/^[a-z]+$/m.test(o)) return res.sendStatus(400);
          res.json(await db.query('select * from t order by ' + o));  // QUI
        });
        """),
    "espressione regolare che lascia passare tutto": ("sql", r"""
        app.get('/x', async (req, res) => {
          const o = String(req.query.o);
          if (!/^.+$/.test(o)) return res.sendStatus(400);
          res.json(await db.query('select * from t order by ' + o));  // QUI
        });
        """),
    "elenco che cresce con la richiesta": ("sql", """
        const COLONNE = ['nome', 'data'];
        app.post('/colonne', (req, res) => { COLONNE.push(req.body.c); res.end(); });
        app.get('/x', async (req, res) => {
          if (!COLONNE.includes(req.query.o)) return res.sendStatus(400);
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "elenco cambiato con un altro nome": ("sql", """
        const COLONNE = ['nome', 'data'];
        const altre = COLONNE;
        app.post('/colonne', (req, res) => { altre.push(req.body.c); res.end(); });
        app.get('/x', async (req, res) => {
          if (!COLONNE.includes(req.query.o)) return res.sendStatus(400);
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "elenco che arriva dalla richiesta": ("sql", """
        app.get('/x', async (req, res) => {
          if (!req.query.colonne.includes(req.query.o)) return res.sendStatus(400);
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "il testo contiene una colonna": ("sql", """
        app.get('/x', async (req, res) => {
          const o = String(req.query.o);
          if (!['nome', 'data'].some(c => o.includes(c))) return res.sendStatus(400);
          res.json(await db.query('select * from t order by ' + o));  // QUI
        });
        """),
    "in su una lista guarda le posizioni": ("sql", """
        const COLONNE = ['nome', 'data'];
        app.get('/x', async (req, res) => {
          const o = req.query.o;
          if (!(o in COLONNE)) return res.sendStatus(400);
          res.json(await db.query('select * from t order by ' + o));  // QUI
        });
        """),
    "elenco con lo stesso valore se manca": ("sql", """
        const COLONNE = { nome: 'nome', data: 'creato_il' };
        app.get('/x', async (req, res) => {
          const o = COLONNE[req.query.o] || req.query.o;
          res.json(await db.query('select * from t order by ' + o));  // QUI
        });
        """),
    "controllo in una funzione asincrona senza await": ("sql", """
        async function controlla(o) { if (!['nome', 'data'].includes(o)) throw new Error('no'); }
        app.get('/x', async (req, res) => {
          controlla(req.query.o);
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "errore preso e ignorato": ("sql", """
        function controlla(o) { if (!['nome', 'data'].includes(o)) throw new Error('no'); }
        app.get('/x', async (req, res) => {
          try { controlla(req.query.o); } catch (e) { console.log(e); }
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "controllo dentro un'altra funzione che nessuno aspetta": ("sql", """
        app.get('/x', async (req, res) => {
          setTimeout(() => { if (!['nome', 'data'].includes(req.query.o)) throw new Error('no'); }, 0);
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "forEach con return non ferma la funzione": ("sql", """
        app.get('/x', async (req, res) => {
          const ids = [].concat(req.query.id);
          ids.forEach(id => { if (isNaN(id)) return; });
          res.json(await db.query(`select * from t where id in (${ids.join(',')})`));  // QUI
        });
        """),
    "some al posto di every": ("sql", """
        app.get('/x', async (req, res) => {
          const ids = [].concat(req.query.id);
          if (!ids.some(id => /^[0-9]+$/.test(id))) return res.sendStatus(400);
          res.json(await db.query(`select * from t where id in (${ids.join(',')})`));  // QUI
        });
        """),
    "una funzione chiamata anche senza controllo": ("sql", """
        const elenca = (o) => db.query('select * from t order by ' + o);  // QUI
        app.get('/x', async (req, res) => {
          if (!['nome', 'data'].includes(req.query.o)) return res.sendStatus(400);
          res.json(await elenca(req.query.o));
        });
        app.get('/y', async (req, res) => { res.json(await elenca(req.query.o)); });
        """),
    # ------------------------------------------------------------------ schemi
    "zod: un testo qualunque": ("sql", """
        const { z } = require('zod');
        const Filtro = z.object({ o: z.string().min(1).max(40) });
        app.get('/x', async (req, res) => {
          const f = Filtro.parse(req.query);
          res.json(await db.query('select * from t order by ' + f.o));  // QUI
        });
        """),
    "zod: esito non controllato e dato di partenza": ("sql", """
        const { z } = require('zod');
        const Filtro = z.object({ o: z.enum(['nome', 'data']) });
        app.get('/x', async (req, res) => {
          const esito = Filtro.safeParse(req.query);
          console.log(esito.success);
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "zod: catch rimette un valore qualunque": ("sql", """
        const { z } = require('zod');
        app.get('/x', async (req, res) => {
          const o = z.enum(['nome', 'data']).catch(req.query.altro).parse(req.query.o);
          res.json(await db.query('select * from t order by ' + o));  // QUI
        });
        """),
    "zod: transform puo' fare qualunque cosa": ("sql", """
        const { z } = require('zod');
        const Filtro = z.object({ n: z.number().transform(n => altro(n)) });
        app.get('/x', async (req, res) => {
          const f = Filtro.parse(req.query);
          res.json(await db.query('select * from t limit ' + f.n));  // QUI
        });
        """),
    "zod: un campo che lo schema non conosce": ("sql", """
        const { z } = require('zod');
        const Filtro = z.object({ n: z.coerce.number() }).passthrough();
        app.get('/x', async (req, res) => {
          const f = Filtro.parse(req.query);
          res.json(await db.query('select * from t order by ' + f.o));  // QUI
        });
        """),
    "zod: numero ricavato ma si usa il testo": ("sql", """
        const { z } = require('zod');
        app.get('/x', async (req, res) => {
          const n = z.union([z.number(), z.string()]).parse(req.query.n);
          res.json(await db.query('select * from t limit ' + n));  // QUI
        });
        """),
    "joi: value senza guardare error": ("sql", """
        const Joi = require('joi');
        const schema = Joi.object({ o: Joi.string().valid('nome', 'data') });
        app.get('/x', async (req, res) => {
          const { value } = schema.validate(req.query);
          res.json(await db.query('select * from t order by ' + value.o));  // QUI
        });
        """),
    "express-validator: nessuno guarda l'esito": ("sql", """
        const { query } = require('express-validator');
        app.get('/x', query('o').isIn(['nome', 'data']), async (req, res) => {
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "express-validator: esito solo scritto nel registro": ("sql", """
        const { query, validationResult } = require('express-validator');
        app.get('/x', query('o').isIn(['nome', 'data']), async (req, res) => {
          if (!validationResult(req).isEmpty()) console.log('dati sbagliati');
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "express-validator: controllato un altro campo": ("sql", """
        const { query, validationResult } = require('express-validator');
        app.get('/x', query('n').isInt(), async (req, res) => {
          if (!validationResult(req).isEmpty()) return res.sendStatus(400);
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "express-validator: controllato il corpo, usata la query": ("sql", """
        const { body, validationResult } = require('express-validator');
        app.post('/x', body('o').isIn(['nome', 'data']), async (req, res) => {
          if (!validationResult(req).isEmpty()) return res.sendStatus(400);
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    # ------------------------------------------------------------------ middleware
    "middleware che va avanti comunque": ("sql", """
        function controlla(req, res, next) {
          if (!['nome', 'data'].includes(req.query.o)) console.log('colonna strana');
          next();
        }
        app.get('/x', controlla, async (req, res) => {
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "middleware che rifiuta e poi va avanti": ("sql", """
        function controlla(req, res, next) {
          if (!['nome', 'data'].includes(req.query.o)) res.sendStatus(400);
          next();
        }
        app.get('/x', controlla, async (req, res) => {
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "middleware registrato dopo la rotta": ("sql", """
        function controlla(req, res, next) {
          if (!['nome', 'data'].includes(req.query.o)) return res.sendStatus(400);
          next();
        }
        app.get('/x', async (req, res) => {
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        app.use(controlla);
        """),
    "middleware su un altro percorso": ("sql", """
        function controlla(req, res, next) {
          if (!['nome', 'data'].includes(req.query.o)) return res.sendStatus(400);
          next();
        }
        app.use('/api', controlla);
        app.get('/x', async (req, res) => {
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "middleware registrato solo a volte": ("sql", """
        function controlla(req, res, next) {
          if (!['nome', 'data'].includes(req.query.o)) return res.sendStatus(400);
          next();
        }
        if (process.env.CONTROLLA) app.use(controlla);
        app.get('/x', async (req, res) => {
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "la stessa funzione su due rotte, una senza controllo": ("sql", """
        function controlla(req, res, next) {
          if (!['nome', 'data'].includes(req.query.o)) return res.sendStatus(400);
          next();
        }
        async function elenca(req, res) {
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        }
        app.get('/x', controlla, elenca);
        app.get('/y', elenca);
        """),
    "middleware che guarda un altro campo": ("sql", """
        const controlla = (req, res, next) => ['nome', 'data'].includes(req.query.o) ? next() : res.sendStatus(400);
        app.get('/x', controlla, async (req, res) => {
          res.json(await db.query('select * from t order by ' + req.query.verso));  // QUI
        });
        """),
    "middleware che da' next a un'altra funzione": ("sql", """
        function controlla(req, res, next) {
          if (['nome', 'data'].includes(req.query.o)) return next();
          verifica(req, next);
        }
        app.get('/x', controlla, async (req, res) => {
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "il corpo si legge dopo il controllo": ("sql", """
        const s = express.Router();
        function controlla(req, res, next) {
          if (req.body && !['nome', 'data'].includes(req.body.o)) return res.sendStatus(400);
          next();
        }
        s.post('/x', controlla, express.json(), async (req, res) => {
          res.json(await db.query('select * from t order by ' + req.body.o));  // QUI
        });
        """),
    "schema dato al middleware, ma l'esito non conta": ("sql", """
        const { z } = require('zod');
        const valida = (schema) => (req, res, next) => { schema.safeParse(req.query); next(); };
        app.get('/x', valida(z.object({ o: z.enum(['nome', 'data']) })), async (req, res) => {
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "schema del corpo, usata la query": ("sql", """
        const { z } = require('zod');
        const valida = (schema) => (req, res, next) => { schema.parse(req.body); next(); };
        app.post('/x', valida(z.object({ o: z.enum(['nome', 'data']) })), async (req, res) => {
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "funzione che avvolge e non controlla": ("sql", """
        const asincrona = (f) => (req, res, next) => Promise.resolve(f(req, res, next)).catch(next);
        app.get('/x', asincrona(async (req, res) => {
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        }));
        """),
    "la funzione che avvolge controlla dopo": ("sql", """
        const protetta = (f) => async (req, res) => {
          await f(req, res);
          if (!['nome', 'data'].includes(req.query.o)) throw new Error('no');
        };
        app.get('/x', protetta(async (req, res) => {
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        }));
        """),
    # ------------------------------------------------------------------ comandi
    "un numero protegge solo il suo pezzo": ("shell", """
        app.get('/x', (req, res) => {
          const n = parseInt(req.query.n, 10);
          cp.exec('ping -c ' + n + ' ' + req.query.host, (e, o) => res.end(o));  // QUI
        });
        """),
    "si toglie solo il punto e virgola": ("shell", """
        app.get('/x', (req, res) => {
          const host = String(req.query.host).replace(/;/g, '');
          cp.exec('ping ' + host, (e, o) => res.end(o));  // QUI
        });
        """),
    "lista di argomenti ma con la shell": ("shell", """
        app.get('/x', (req, res) => {
          cp.spawn('ping', ['-c', '1', req.query.host], { shell: true }).stdout.pipe(res);  // QUI
        });
        """),
    "lista di argomenti a bash -c": ("shell", """
        app.get('/x', (req, res) => {
          cp.execFile('bash', ['-c', 'ping ' + req.query.host], (e, o) => res.end(o));  // QUI
        });
        """),
    "basename non protegge un comando": ("shell", """
        app.get('/x', (req, res) => {
          cp.exec('convert ' + path.basename(req.query.f) + ' out.png', (e, o) => res.end(o));  // QUI
        });
        """),
    "virgolette messe a mano": ("shell", """
        app.get('/x', (req, res) => {
          cp.exec('convert "' + req.query.f + '" out.png', (e, o) => res.end(o));  // QUI
        });
        """),
    "programma scelto dalla richiesta": ("shell", """
        app.get('/x', (req, res) => {
          cp.execFile(req.query.programma, ['--version'], (e, o) => res.end(o));  // QUI
        });
        """),
    # ------------------------------------------------------------------ indirizzi
    "nessun controllo sull'indirizzo": ("url", """
        app.get('/x', async (req, res) => { res.send(await (await fetch(req.query.u)).text()); });  // QUI
        """),
    "indirizzo che comincia bene ma senza barra": ("url", """
        app.get('/x', async (req, res) => {
          const u = String(req.query.u);
          if (!u.startsWith('https://api.example.org')) return res.sendStatus(400);
          res.json(await (await fetch(u)).json());  // QUI
        });
        """),
    "il sito compare da qualche parte": ("url", """
        app.get('/x', async (req, res) => {
          const u = String(req.query.u);
          if (!u.includes('example.org')) return res.sendStatus(400);
          res.json(await (await fetch(u)).json());  // QUI
        });
        """),
    "il sito finisce bene ma senza punto": ("url", """
        app.get('/x', async (req, res) => {
          const u = new URL(String(req.query.u));
          if (!u.hostname.endsWith('example.org')) return res.sendStatus(400);
          res.json(await (await fetch(u)).json());  // QUI
        });
        """),
    "solo il protocollo": ("url", """
        app.get('/x', async (req, res) => {
          const u = new URL(String(req.query.u));
          if (u.protocol !== 'https:') return res.sendStatus(400);
          res.json(await (await fetch(u)).json());  // QUI
        });
        """),
    "vietati solo due nomi": ("url", """
        app.get('/x', async (req, res) => {
          const u = new URL(String(req.query.u));
          if (['localhost', '127.0.0.1'].includes(u.hostname)) return res.sendStatus(400);
          res.json(await (await fetch(u)).json());  // QUI
        });
        """),
    "un indirizzo assoluto scavalca la base": ("url", """
        app.get('/x', async (req, res) => {
          const u = new URL(String(req.query.u), 'https://api.example.org/');
          res.json(await (await fetch(u)).json());  // QUI
        });
        """),
    "il dato e' l'inizio del nome del sito": ("url", """
        app.get('/x', async (req, res) => {
          res.json(await (await fetch(`https://${req.query.s}.example.org/`)).json());  // QUI
        });
        """),
    "sito controllato, contattato un altro indirizzo": ("url", """
        app.get('/x', async (req, res) => {
          const u = new URL(String(req.query.u));
          if (u.hostname !== 'api.example.org') return res.sendStatus(400);
          res.json(await (await fetch(String(req.query.v))).json());  // QUI
        });
        """),
    # ------------------------------------------------------------------ rinvii
    "comincia con una barra": ("redirect", """
        app.get('/x', (req, res) => {
          const d = String(req.query.d);
          if (!d.startsWith('/')) return res.sendStatus(400);
          res.redirect(d);  // QUI
        });
        """),
    "elenco controllato dopo il rinvio": ("redirect", """
        app.get('/x', (req, res) => {
          res.redirect(req.query.d);  // QUI
          if (!['/a', '/b'].includes(req.query.d)) console.log('strano');
        });
        """),
    # ------------------------------------------------------------------ pagine
    "nessuna protezione nella pagina": ("html", """
        app.get('/x', (req, res) => { res.send('<h1>' + req.query.n + '</h1>'); });  // QUI
        """),
    "si toglie un solo segno minore": ("html", """
        app.get('/x', (req, res) => { res.send('<h1>' + String(req.query.n).replace('<', '&lt;') + '</h1>'); });  // QUI
        """),
    "si toglie solo script": ("html", """
        app.get('/x', (req, res) => { res.send('<h1>' + String(req.query.n).replace(/<script>/gi, '') + '</h1>'); });  // QUI
        """),
    "protetto ma dentro uno script": ("html", """
        const escapeHtml = require('escape-html');
        app.get('/x', (req, res) => { res.send('<script>var a = ' + escapeHtml(req.query.n) + ';</script>'); });  // QUI
        """),
    "protetto ma in un attributo senza virgolette": ("html", """
        const escapeHtml = require('escape-html');
        app.get('/x', (req, res) => { res.send('<input value=' + escapeHtml(req.query.n) + '>'); });  // QUI
        """),
    "protetto ma in un collegamento": ("html", """
        const escapeHtml = require('escape-html');
        app.get('/x', (req, res) => { res.send('<a href="' + escapeHtml(req.query.n) + '">vai</a>'); });  // QUI
        """),
    "JSON dentro uno script": ("html", """
        app.get('/x', (req, res) => { res.send('<script>var a = ' + JSON.stringify(req.query.n) + ';</script>'); });  // QUI
        """),
    "protetto uno solo dei due pezzi": ("html", """
        const escapeHtml = require('escape-html');
        app.get('/x', (req, res) => { res.send(`<h1>${escapeHtml(req.query.n)}</h1><p>${req.query.t}</p>`); });  // QUI
        """),
    # ------------------------------------------------------------------ codice
    "eval di un testo": ("code", """
        app.get('/x', (req, res) => {
          if (typeof req.query.e !== 'string') return res.sendStatus(400);
          res.json(eval(req.query.e));  // QUI
        });
        """),
    "eval di lettere e parentesi": ("code", r"""
        app.get('/x', (req, res) => {
          const e = String(req.query.e);
          if (!/^[a-z().]+$/.test(e)) return res.sendStatus(400);
          res.json(eval(e));  // QUI
        });
        """),
    # ------------------------------------------------------------------ altri controlli che sembrano bastare
    "join controllato, resolve usato": ("path", """
        app.get('/f', (req, res) => {
          const n = String(req.query.n);
          if (!path.join(BASE, n).startsWith(BASE + path.sep)) return res.sendStatus(403);
          res.end(fs.readFileSync(path.resolve(BASE, n)));  // QUI
        });
        """),
    "due funzioni dalla stessa fabbrica": ("sql", """
        const in_elenco = (elenco) => (x) => elenco.includes(x);
        const buona = in_elenco(['nome', 'data']);
        app.get('/x', async (req, res) => {
          const cattiva = in_elenco(req.query.colonne);
          if (!cattiva(req.query.o)) return res.sendStatus(400);
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "parseInt con il dato di riserva": ("sql", """
        app.get('/x', async (req, res) => {
          const n = parseInt(req.query.n, 10) || req.query.n;
          res.json(await db.query('select * from t limit ' + n));  // QUI
        });
        """),
    "indexOf senza confronto": ("sql", """
        const COLONNE = ['nome', 'data'];
        app.get('/x', async (req, res) => {
          if (!COLONNE.indexOf(req.query.o)) return res.sendStatus(400);
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "la richiesta cambia dopo il controllo": ("sql", """
        app.post('/x', async (req, res) => {
          if (!['nome', 'data'].includes(req.body.o)) return res.sendStatus(400);
          Object.assign(req.body, req.query);
          res.json(await db.query('select * from t order by ' + req.body.o));  // QUI
        });
        """),
    "un campo riscritto dopo il controllo": ("sql", """
        app.post('/x', async (req, res) => {
          if (!['nome', 'data'].includes(req.body.o)) return res.sendStatus(400);
          req.body.o = decodeURIComponent(req.body.p);
          res.json(await db.query('select * from t order by ' + req.body.o));  // QUI
        });
        """),
    "switch che cade nel caso dopo": ("sql", """
        app.get('/x', async (req, res) => {
          let o = req.query.o;
          switch (req.query.modo) {
            case 'sicuro': o = 'nome';
            default: o = req.query.o;
          }
          res.json(await db.query('select * from t order by ' + o));  // QUI
        });
        """),
    "then che nessuno aspetta": ("sql", """
        const controlla = async (o) => { if (!['nome', 'data'].includes(o)) throw new Error('no'); };
        app.get('/x', async (req, res) => {
          controlla(req.query.o).catch(() => res.sendStatus(400));
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "controllo asincrono usato come risposta": ("sql", """
        const valida = async (o) => ['nome', 'data'].includes(o);
        app.get('/x', async (req, res) => {
          if (!valida(req.query.o)) return res.sendStatus(400);
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "variabile cambiata da una funzione interna": ("sql", """
        app.get('/x', async (req, res) => {
          let o = 'nome';
          req.on('data', (pezzo) => { o = pezzo; });
          await fine(req);
          res.json(await db.query('select * from t order by ' + o));  // QUI
        });
        """),
    "next con un errore ma senza fermarsi": ("sql", """
        app.get('/x', async (req, res, next) => {
          if (!['nome', 'data'].includes(req.query.o)) next(new Error('no'));
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "un secondo middleware rimette il dato": ("sql", """
        const controlla = (req, res, next) => ['nome', 'data'].includes(req.body.o) ? next() : res.sendStatus(400);
        const riscrivi = (req, res, next) => { req.body.o = req.query.o; next(); };
        app.post('/x', controlla, riscrivi, async (req, res) => {
          res.json(await db.query('select * from t order by ' + req.body.o));  // QUI
        });
        """),
    "un middleware che non si conosce riscrive il corpo": ("sql", """
        const altro = require('altro-pacchetto');
        const controlla = (req, res, next) => { req.body.o = parseInt(req.body.o, 10); next(); };
        app.post('/x', controlla, async (req, res) => {
          altro(req.body);
          res.json(await db.query('select * from t order by ' + req.body.p));  // QUI
        });
        """),
    "middleware su un altro router": ("sql", """
        const altre = express.Router();
        altre.use((req, res, next) => ['nome', 'data'].includes(req.query.o) ? next() : res.sendStatus(400));
        app.get('/x', async (req, res) => {
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "router.param di un altro parametro": ("sql", """
        app.param('altro', (req, res, next, id) => (Number.isInteger(Number(id)) ? next() : res.sendStatus(400)));
        app.get('/x/:id', async (req, res) => {
          res.json(await db.query('select * from t where id = ' + req.params.id));  // QUI
        });
        """),
    "validator: un indirizzo ben scritto": ("url", """
        const validator = require('validator');
        app.get('/x', async (req, res) => {
          const u = String(req.query.u);
          if (!validator.isURL(u)) return res.sendStatus(400);
          res.json(await (await fetch(u)).json());  // QUI
        });
        """),
    "zod: un indirizzo ben scritto": ("url", """
        const { z } = require('zod');
        app.get('/x', async (req, res) => {
          const u = z.string().url().parse(req.query.u);
          res.json(await (await fetch(u)).json());  // QUI
        });
        """),
    "zod: enum oppure un testo": ("sql", """
        const { z } = require('zod');
        const Filtro = z.object({ o: z.enum(['nome', 'data']).or(z.string()) });
        app.get('/x', async (req, res) => {
          const f = Filtro.parse(req.query);
          res.json(await db.query('select * from t order by ' + f.o));  // QUI
        });
        """),
    "zod: parseAsync senza await": ("sql", """
        const { z } = require('zod');
        const Filtro = z.object({ o: z.enum(['nome', 'data']) });
        app.get('/x', async (req, res) => {
          Filtro.parseAsync(req.query);
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "yup: isValid senza await": ("sql", """
        const yup = require('yup');
        const schema = yup.object({ o: yup.string().oneOf(['nome', 'data']) });
        app.get('/x', async (req, res) => {
          if (!schema.isValid(req.query)) return res.sendStatus(400);
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "Fastify: schema che non rifiuta": ("sql", """
        const fastify = require('fastify')();
        fastify.get('/x', {
          attachValidation: true,
          schema: { querystring: { type: 'object', properties: { o: { type: 'string', enum: ['nome', 'data'] } } } },
        }, async (request, reply) => db.query('select * from t order by ' + request.query.o));  // QUI
        """),
    "Fastify: schema del corpo, usata la query": ("sql", """
        const fastify = require('fastify')();
        fastify.post('/x', {
          schema: { body: { type: 'object', properties: { o: { type: 'string', enum: ['nome', 'data'] } } } },
        }, async (request, reply) => db.query('select * from t order by ' + request.query.o));  // QUI
        """),
    "Koa: il corpo della risposta": ("html", """
        const Koa = require('koa');
        const koa = new Koa();
        koa.use(async (ctx) => {
          ctx.body = '<h1>' + ctx.query.n + '</h1>';  // QUI
        });
        """),
    "classe con un controllo che non ferma": ("sql", """
        class Elenchi {
          controlla(o) { return ['nome', 'data'].includes(o); }
          async tutti(o) {
            this.controlla(o);
            return db.query('select * from t order by ' + o);  // QUI
          }
        }
        app.get('/x', async (req, res) => { res.json(await new Elenchi().tutti(req.query.o)); });
        """),
    "campo di una classe che arriva dalla richiesta": ("sql", """
        class Elenchi {
          constructor(o) { this.ordine = o; }
          tutti() { return db.query('select * from t order by ' + this.ordine); }  // QUI
        }
        app.get('/x', async (req, res) => { res.json(await new Elenchi(req.query.o).tutti()); });
        """),
    "un ciclo che controlla solo il primo": ("sql", """
        app.get('/x', async (req, res) => {
          const colonne = String(req.query.c).split(',');
          if (!['nome', 'data'].includes(colonne[0])) return res.sendStatus(400);
          res.json(await db.query('select ' + colonne.join(',') + ' from t'));  // QUI
        });
        """),
    "filter che non scarta niente": ("sql", """
        app.get('/x', async (req, res) => {
          const colonne = String(req.query.c).split(',').filter(Boolean);
          res.json(await db.query('select ' + colonne.join(',') + ' from t'));  // QUI
        });
        """),
    "filter controllato e lista di partenza usata": ("sql", """
        app.get('/x', async (req, res) => {
          const colonne = String(req.query.c).split(',');
          const buone = colonne.filter(c => ['nome', 'data'].includes(c));
          console.log(buone.length);
          res.json(await db.query('select ' + colonne.join(',') + ' from t'));  // QUI
        });
        """),
    "location di un'altra pagina": ("redirect", """
        app.get('/x', (req, res) => {
          const u = new URL(String(req.query.d), 'https://example.org');
          res.redirect(u.pathname);  // QUI
        });
        """),
    "openExternal di un indirizzo qualunque": ("external", """
        const { shell, ipcMain } = require('electron');
        ipcMain.handle('apri', (evento, u) => { shell.openExternal(u); });  // QUI
        """),
    "escape di una pagina usato in una query": ("sql", """
        const escapeHtml = require('escape-html');
        app.get('/x', async (req, res) => { res.json(await db.query('select * from t order by ' + escapeHtml(req.query.o))); });  // QUI
        """),
    "codificato per un indirizzo, usato in una query": ("sql", """
        app.get('/x', async (req, res) => { res.json(await db.query('select * from t order by ' + encodeURIComponent(req.query.o))); });  // QUI
        """),
}

ALTRI_FILE_NON_BASTA = {
    "Express 5 rilegge la query a ogni accesso": ("sql", {
        "app.js": """
            app.get('/x', async (req, res) => {
              req.query.o = 'nome';
              res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
            });
            """,
        "package.json": """
            {"name": "x", "private": true, "dependencies": {"express": "^5.0.0"}}
            """}),
    "funzione offerta da un pacchetto pubblico": ("sql", {
        "app.js": """
            exports.elenca = (o) => db.query('select * from t order by ' + o);  // QUI
            """,
        "usa.js": """
            const { elenca } = require('./app');
            elenca('nome');
            """,
        "package.json": """
            {"name": "x", "main": "app.js"}
            """}),
    "TypeScript: il tipo dichiarato non controlla niente": ("sql", {
        "app.ts": """
            import express, { Request, Response } from 'express';
            import { Pool } from 'pg';
            const app = express();
            const db = new Pool();
            type Filtro = { ordine: 'nome' | 'data'; limite: number };
            app.get('/x', async (req: Request<{}, {}, {}, Filtro>, res: Response) => {
              const { ordine, limite } = req.query as Filtro;
              res.json(await db.query(`select * from t order by ${ordine} limit ${limite}`));  // QUI
            });
            """}),
    "il controllo dell'altro file guarda altro": ("sql", {
        "app.js": """
            const { controlla } = require('./sicurezza');
            app.get('/x', controlla, async (req, res) => {
              res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
            });
            """,
        "sicurezza.js": """
            exports.controlla = (req, res, next) => { if (!req.user) return res.sendStatus(401); next(); };
            """}),
    "router montato due volte, una senza controllo": ("sql", {
        "app.js": """
            const rotte = express.Router();
            rotte.get('/x', async (req, res) => {
              res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
            });
            module.exports = rotte;
            """,
        "server.js": """
            const express = require('express');
            const rotte = require('./app');
            const controlla = (req, res, next) => ['nome', 'data'].includes(req.query.o) ? next() : res.sendStatus(400);
            const server = express();
            server.use('/a', controlla, rotte);
            server.use('/b', rotte);
            """}),
    "elenco cambiato dall'altro file": ("sql", {
        "app.js": """
            const { COLONNE } = require('./colonne');
            app.get('/x', async (req, res) => {
              if (!COLONNE.includes(req.query.o)) return res.sendStatus(400);
              res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
            });
            """,
        "colonne.js": """
            const COLONNE = ['nome'];
            exports.COLONNE = COLONNE;
            exports.aggiungi = (c) => COLONNE.push(c);
            """}),
    "controllo importato da un file che non c'e'": ("sql", {
        "app.js": """
            const { controlla } = require('./manca');
            app.get('/x', controlla, async (req, res) => {
              res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
            });
            """}),
    "una funzione del progetto con il nome di una libreria": ("html", {
        "app.js": """
            const escapeHtml = require('./escape-html');
            app.get('/x', (req, res) => { res.send('<h1>' + escapeHtml(req.query.n) + '</h1>'); });  // QUI
            """,
        "escape-html.js": """
            module.exports = (t) => t;
            """}),
}

BASTA = {
    "archivio nato con il server": ("path", "resti dentro la cartella", ARCHIVIO + """
        module.exports = function creaServer(cartella) {
          const srv = express();
          const archivio = new Archivio(cartella);
          srv.get('/x', (req, res) => {
            const p = archivio.trova(req.query.n);
            if (p === null) return res.sendStatus(404);
            fs.createReadStream(p).pipe(res);  // QUI
          });
          return srv;
        };
        """),
    "relativo con riserva": ("path", "controllato", """
        const fs = require('fs');
        const path = require('path');
        const ROOT = path.resolve('/srv/pagine');
        app.get('/x', async (req, res) => {
          const n = String(req.query.n || 'indice.md');
          const t = path.resolve(ROOT, n);
          const r = path.relative(ROOT, t);
          if (r.startsWith('..') || path.isAbsolute(r)) return res.sendStatus(400);
          res.send(fs.readFileSync(t, 'utf8')); // QUI
        });
        """),
    "relativo in una funzione che da' null": ("path", "controllato", """
        const fs = require('fs');
        const path = require('path');
        const ROOT = path.resolve('/srv/pagine');
        function trova(n) {
          const t = path.resolve(ROOT, n);
          const r = path.relative(ROOT, t);
          if (!r || r.startsWith('..') || path.isAbsolute(r)) return null;
          return t;
        }
        app.get('/x', async (req, res) => {
          const t = trova(String(req.query.n || 'indice.md'));
          if (!t) return res.sendStatus(400);
          res.send(fs.readFileSync(t, 'utf8')); // QUI
        });
        """),
    "sito uguale a quello del programma": ("redirect", "confrontato", """
        const SITO = new URL('https://portale.example.com/');
        app.get('/x', async (req, res) => {
          const u = req.query.u || '/';
          const t = new URL(u, SITO);
          if (t.host !== SITO.host || t.protocol !== SITO.protocol) return res.sendStatus(400);
          res.redirect(t.href); // QUI
        });
        """),
    "sito controllato, si usa il dato": ("redirect", "confrontato", """
        const SITO = new URL('https://portale.example.com/');
        app.get('/x', async (req, res) => {
          const u = req.query.u || '/';
          const t = new URL(u, SITO);
          if (t.host !== SITO.host || t.protocol !== SITO.protocol) return res.sendStatus(400);
          res.redirect(u); // QUI
        });
        """),
    "sito con origin": ("redirect", "confrontato", """
        const SITO = new URL('https://portale.example.com/');
        app.get('/x', async (req, res) => {
          const u = req.query.u || '/';
          const t = new URL(u, SITO);
          if (t.origin !== SITO.origin) return res.sendStatus(400);
          res.redirect(t.href); // QUI
        });
        """),
    "joi in un modo e nell'altro": ("url", "accetta", """
        const Joi = require('joi');
        const S = Joi.object({ sito: Joi.string().valid('a.example.com', 'b.example.com').required() });
        const valida = (s) => (req, res, next) => { const { value, error } = s.validate(req.body); if (error) { res.sendStatus(400); return; } req.body = value; next(); };
        app.post('/x', valida(S), async (req, res) => {
          const { sito } = req.body;
          const r = await fetch(`https://${sito}/api`); // QUI
          res.json(await r.json());
        });
        """),
    "campo con il nome della funzione": ("sql", "passare", """
        async function righe(x) {
          return db.query('SELECT a FROM t LIMIT ' + x); // QUI
        }
        app.get('/x', async (req, res) => {
          res.json({ righe: await righe(Number(req.query.n) || 10) });
        });
        """),
    "nunjucks protetto": ("html", "variabile", """
        const nunjucks = require('nunjucks');
        const env = new nunjucks.Environment(null, { autoescape: true });
        app.get('/x', async (req, res) => {
          res.send(env.renderString('<p>{{ n }}</p>', { n: req.query.n })); // QUI
        });
        """),
    "handlebars protetto": ("html", "variabile", """
        const Handlebars = require('handlebars');
        const pagina = Handlebars.compile('<h1>{{nome}}</h1>');
        app.get('/x', async (req, res) => {
          res.send(pagina({ nome: req.query.n })); // QUI
        });
        """),
    "mustache protetto": ("html", "variabile", """
        const Mustache = require('mustache');
        app.get('/x', async (req, res) => {
          res.send(Mustache.render('<ul>{{#voci}}<li>{{nome}}</li>{{/voci}}</ul>', { voci: [{ nome: req.query.n }] })); // QUI
        });
        """),
    "ejs protetto": ("html", "variabile", """
        const ejs = require('ejs');
        app.get('/x', async (req, res) => {
          res.send(ejs.render('<p title="<%= n %>"><%= n %></p>', { n: req.query.n })); // QUI
        });
        """),
    "giro che scarta": ("sql", "controllato", """
        app.get('/x', async (req, res) => {
          const parti = [];
          for (const x of String(req.query.o).split(',')) {
            if (!['a', 'b'].includes(x)) continue;
            parti.push(x);
          }
          const o = parti.join(', ');
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "giro che rifiuta": ("sql", "controllato", """
        app.get('/x', async (req, res) => {
          const parti = [];
          for (const x of String(req.query.o).split(',')) {
            if (!/^[a-z]+$/.test(x)) return res.sendStatus(400);
            parti.push(x);
          }
          const o = parti.join(', ');
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "origin con riserva": ("redirect", "confrontato", """
        app.get('/x', async (req, res) => {
          const u = new URL(String(req.query.u || '/'), 'https://app.example.com');
          if (u.origin !== 'https://app.example.com') return res.sendStatus(400);
          res.redirect(u.href); // QUI
        });
        """),
    "origin in una funzione": ("redirect", "confrontato", """
        const ORIGINE = 'https://app.example.com';
        function interna(v) {
          try {
            const url = new URL(v, ORIGINE);
            return url.origin === ORIGINE ? url.href : null;
          } catch { return null; }
        }
        app.get('/x', async (req, res) => {
          const meta = interna(String(req.query.poi || '/'));
          res.redirect(meta || ORIGINE); // QUI
        });
        """),
    "hostname in una variabile": ("url", "controllato", """
        const SITI = new Set(['a.example.com']);
        app.get('/x', async (req, res) => {
          const u = new URL(String(req.query.u));
          const h = u.hostname;
          if (!SITI.has(h)) return res.sendStatus(400);
          res.json(await axios.get(u.href)); // QUI
        });
        """),
    "hostname scomposto": ("url", "controllato", """
        const SITI = new Set(['a.example.com']);
        app.get('/x', async (req, res) => {
          const u = String(req.query.u);
          const { hostname, protocol } = new URL(u);
          if (protocol !== 'https:' || !SITI.has(hostname)) return res.sendStatus(400);
          res.json(await axios.get(u)); // QUI
        });
        """),
    "download col nome solo": ("path", "path.basename", """
        const CART = path.join(__dirname, 'dati');
        app.get('/x', async (req, res) => {
          const name = path.basename(String(req.query.file || ''));
          if (!name || name.startsWith('.')) return res.sendStatus(400);
          res.download(path.join(CART, name), (err) => { if (err) res.sendStatus(404); }); // QUI
        });
        """),
    "router.param e cartella": ("path", "controllato", """
        const CART = path.join(__dirname, 'dati');
        app.param('id', (req, res, next, id) => {
          if (!/^[a-f0-9]{24}$/.test(id)) return res.sendStatus(404);
          next();
        });
        app.get('/n/:id', async (req, res) => {
          res.end(fs.readFileSync(path.join(CART, `${req.params.id}.json`))); // QUI
        });
        """),
    "cartella con numero e poi base": ("path", "controllato", """
        const CART = path.join(__dirname, 'dati');
        app.get('/x', async (req, res) => {
          const d = path.join(CART, String(Number(req.query.n)));
          const p = path.resolve(d, String(req.query.f));
          if (!p.startsWith(d + path.sep)) return res.sendStatus(403);
          return res.end(fs.readFileSync(p)); // QUI
        });
        """),
    "eval di soli numeri e segni": ("code", "controllato", r"""
        app.get('/x', async (req, res) => {
          const f = String(req.query.f || '');
          if (f.length > 60 || !/^[0-9+\-*/().\s]+$/.test(f)) return res.sendStatus(400);
          res.json(eval(f)); // QUI
        });
        """),
    "Function di soli numeri e segni": ("code", "controllato", r"""
        app.get('/x', async (req, res) => {
          const f = String(req.query.f || '');
          if (!/^[\d+\-*/(). ]+$/.test(f)) return res.sendStatus(400);
          res.json(new Function(`return (${f})`)()); // QUI
        });
        """),
    "redirect con modello interno": ("redirect", "controllato", r"""
        app.get('/x', async (req, res) => {
          const u = String(req.query.u || '/');
          if (!/^\/[\w-]+(\/[\w-]+)*$/.test(u)) return res.sendStatus(400);
          res.redirect(u); // QUI
        });
        """),
    "redirect che comincia con una lettera": ("redirect", "controllato", r"""
        app.get('/x', async (req, res) => {
          const u = String(req.query.u || '/');
          if (!/^\/[a-z]/i.test(u)) return res.sendStatus(400);
          res.redirect(u); // QUI
        });
        """),
    "gruppo di exec": ("sql", "espressione", r"""
        app.get('/x', async (req, res) => {
          const m = /^(\d{4})-(\w+)$/.exec(String(req.query.o));
          if (!m) return res.sendStatus(400);
          const o = `t_${m[1]}_${m[2]}`;
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "gruppi con nome": ("sql", "espressione", r"""
        app.get('/x', async (req, res) => {
          const m = String(req.query.o).match(/^(?<a>\d+):(?<b>[a-z]+)$/);
          if (!m) return res.sendStatus(400);
          const { b } = m.groups;
          const o = b + m.groups.a;
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "gruppi smontati": ("sql", "espressione", r"""
        app.get('/x', async (req, res) => {
          const m = /^(\d{4})-(\w+)$/.exec(String(req.query.o));
          if (!m) return res.sendStatus(400);
          const [, anno, mese] = m;
          const o = anno + mese;
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "aiutante con riserva": ("sql", "controllato", """
        const valida = (v) => ['a', 'b'].includes(v);
        app.get('/x', async (req, res) => {
          const o = String(req.query.o || 'a');
          if (!valida(o)) return res.sendStatus(400);
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "aiutante che lancia, con riserva": ("sql", "controllato", """
        function controlla(v) { if (!/^[a-z]+$/.test(v)) throw new Error('no'); }
        app.get('/x', async (req, res) => {
          const o = String(req.query.o ?? 'a');
          controlla(o);
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "oggetto con esito": ("sql", "controllato", """
        function scegli(v) { return ['a', 'b'].includes(v) ? { ok: true, valore: v } : { ok: false, errore: 'no' }; }
        app.get('/x', async (req, res) => {
          const r = scegli(String(req.query.o));
          if (!r.ok) return res.status(400).send(r.errore);
          const o = r.valore;
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "trova nell'elenco": ("sql", "scritto", """
        app.get('/x', async (req, res) => {
          const o = ['a', 'b'].find((x) => x === req.query.o) || 'a';
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "middleware errore e buono": ("sql", "controllato", """
        app.use((req, res, next) => { if (!['a','b'].includes(req.query.o)) return res.sendStatus(400); next(); });
        app.get('/x', async (req, res) => {
          const o = req.query.o;
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "tabella con riserva fissa": ("sql", "elenco", """
        const T = { a: 'nome' };
        app.get('/x', async (req, res) => {
          const o = Object.hasOwn(T, req.query.o) ? T[req.query.o] : 'nome';
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "tabella ??": ("sql", "elenco", """
        const T = new Map([['a', 'nome'], ['b', 'data']]);
        app.get('/x', async (req, res) => {
          const o = T.get(req.query.o) ?? 'nome';
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "hasOwnProperty e chiave": ("sql", "controllato", """
        const T = { a: 1, b: 2 };
        app.get('/x', async (req, res) => {
          const o = req.query.o;
          if (!Object.prototype.hasOwnProperty.call(T, o)) return res.sendStatus(400);
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "Object.keys includes": ("sql", "controllato", """
        const T = { a: 1, b: 2 };
        app.get('/x', async (req, res) => {
          const o = req.query.o;
          if (!Object.keys(T).includes(o)) return res.sendStatus(400);
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "find su elenco": ("sql", "scritto", """
        const C = ['nome', 'data'];
        app.get('/x', async (req, res) => {
          const o = C.find((c) => c === req.query.o) || 'nome';
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "direzione": ("sql", "scritto", """
        app.get('/x', async (req, res) => {
          const giu = req.query.giu === '1' ? 'DESC' : 'ASC';
          return res.json(await db.query(`select * from t order by nome ${giu}`)); // QUI
        });
        """),
    "Math.min": ("sql", "passare", """
        app.get('/x', async (req, res) => {
          const n = Math.min(Number(req.query.n) || 10, 100);
          return res.json(await db.query(`select * from t limit ${n}`)); // QUI
        });
        """),
    "~~": ("sql", "risultato", """
        app.get('/x', async (req, res) => {
          const n = req.query.n | 0;
          return res.json(await db.query(`select * from t limit ${n}`)); // QUI
        });
        """),
    "throw in una classe di errore": ("sql", "controllato", """
        class NonValido extends Error {}
        function colonna(v) { if (!['a','b'].includes(v)) throw new NonValido(v); return v; }
        app.get('/x', async (req, res) => {
          const o = colonna(req.query.o);
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    "path.normalize e startsWith": ("path", "controllato", """
        const B = path.join(__dirname, 'dati') + path.sep;
        app.get('/x', async (req, res) => {
          const p = path.normalize(B + String(req.query.n));
          if (!p.startsWith(B)) return res.sendStatus(403);
          return res.end(fs.readFileSync(p)); // QUI
        });
        """),
    "replace barre": ("path", "sostituiti", """
        app.get('/x', async (req, res) => {
          const n = String(req.query.n).replace(/[^a-z0-9_-]/gi, '');
          const p = path.join('dati', n + '.txt');
          return res.end(fs.readFileSync(p)); // QUI
        });
        """),
    "uuid validate": ("path", "uuid.validate", """
        const { validate } = require('uuid');
        app.get('/x', async (req, res) => {
          if (!validate(req.query.n)) return res.sendStatus(400);
          const p = path.join('dati', req.query.n + '.txt');
          return res.end(fs.readFileSync(p)); // QUI
        });
        """),
    "readdir": ("path", "cartella", """
        app.get('/x', async (req, res) => {
          const tutti = fs.readdirSync('dati');
          const n = req.query.n;
          if (!tutti.includes(n)) return res.sendStatus(404);
          const p = path.join('dati', n);
          return res.end(fs.readFileSync(p)); // QUI
        });
        """),
    "openExternal https": ("external", "controllato", """
        require('electron').ipcMain.on('apri', (e, u) => { if (!u.startsWith('https://')) return; require('electron').shell.openExternal(u); // QUI
        });
        """),
    "openExternal protocollo": ("external", "controllato", """
        require('electron').ipcMain.on('apri', (e, u) => { const x = new URL(u); if (!['https:', 'mailto:'].includes(x.protocol)) return; require('electron').shell.openExternal(x.href); // QUI
        });
        """),
    "origin": ("url", "confrontato", """
        app.get('/x', async (req, res) => {
          const u = new URL(req.query.u);
          if (u.origin !== 'https://example.com') return res.sendStatus(400);
          const r = await fetch(u.href); // QUI
          res.end(await r.text());
        });
        """),
    "new URL e pathname": ("url", "indirizzo", """
        app.get('/x', async (req, res) => {
          const u = new URL('https://example.com/cerca');
          u.searchParams.set('q', String(req.query.q));
          const r = await fetch(u); // QUI
          res.end(await r.text());
        });
        """),
    "axios params": ("url", "indirizzo", """
        const axios = require('axios');
        app.get('/x', async (req, res) => {
          const r = await axios.get('https://example.com/cerca', { params: { q: req.query.q } }); // QUI
          res.json(r.data);
        });
        """),
    "he.encode": ("html", "he.encode", """
        const he = require('he');
        app.get('/x', async (req, res) => {
          res.send('<p>' + he.encode(String(req.query.n)) + '</p>'); // QUI
        });
        """),
    "lodash escape": ("html", "lodash.escape", """
        const _ = require('lodash');
        app.get('/x', async (req, res) => {
          res.send('<p>' + _.escape(req.query.n) + '</p>'); // QUI
        });
        """),
    "validator escape": ("html", "validator.escape", """
        const validator = require('validator');
        app.get('/x', async (req, res) => {
          res.send('<p>' + validator.escape(String(req.query.n)) + '</p>'); // QUI
        });
        """),
    "xss": ("html", "eseguire", """
        const xss = require('xss');
        app.get('/x', async (req, res) => {
          res.send('<p>' + xss(String(req.query.n)) + '</p>'); // QUI
        });
        """),
    "sanitize-html": ("html", "sanitize", """
        const sanitizeHtml = require('sanitize-html');
        app.get('/x', async (req, res) => {
          res.send('<p>' + sanitizeHtml(String(req.query.n)) + '</p>'); // QUI
        });
        """),
    "pg-format %I": ("sql", "protegge", """
        const format = require('pg-format');
        app.get('/x', async (req, res) => {
          return res.json(await db.query(format('select * from t order by %I', req.query.o))); // QUI
        });
        """),
    "mysql.escapeId": ("sql", "mysql2.escapeId", """
        const mysql = require('mysql2');
        app.get('/x', async (req, res) => {
          return res.json(await db.query('select * from t order by ' + mysql.escapeId(String(req.query.o)))); // QUI
        });
        """),
    "zod transform e enum nativo": ("sql", "accetta", """
        const { z } = require('zod');
        const O = z.enum(['a', 'b']);
        app.get('/x', async (req, res) => {
          const o = O.parse(req.query.o);
          return res.json(await db.query('select * from t order by ' + o)); // QUI
        });
        """),
    # ------------------------------------------------------------------ percorsi
    "startsWith con il separatore": ("path", "resti dentro la cartella", """
        app.get('/f', (req, res) => {
          const p = path.resolve(BASE, String(req.query.n));
          if (!p.startsWith(BASE + path.sep)) return res.sendStatus(403);
          res.sendFile(p);  // QUI
        });
        """),
    "startsWith con la barra in fondo": ("path", "resti dentro la cartella", """
        app.get('/f', (req, res) => {
          const p = path.join(BASE, String(req.query.n));
          if (p.startsWith(BASE + '/')) res.sendFile(p);  // QUI
          else res.sendStatus(403);
        });
        """),
    "startsWith con throw": ("path", "resti dentro la cartella", """
        app.get('/f', (req, res) => {
          const p = path.resolve(BASE, String(req.query.n));
          if (p !== BASE && !p.startsWith(`${BASE}${path.sep}`)) throw new Error('fuori');
          fs.createReadStream(p).pipe(res);  // QUI
        });
        """),
    "relative e isAbsolute": ("path", "resti dentro la cartella", """
        app.get('/f', (req, res) => {
          const p = path.resolve(BASE, String(req.query.n));
          const r = path.relative(BASE, p);
          if (r.startsWith('..') || path.isAbsolute(r)) return res.sendStatus(403);
          res.end(fs.readFileSync(p));  // QUI
        });
        """),
    "basename dentro la cartella": ("path", "path.basename", """
        app.get('/f', (req, res) => { res.sendFile(path.join(BASE, path.basename(String(req.query.n)))); });  // QUI
        """),
    "basename del parametro, in una variabile": ("path", "path.basename", """
        app.get('/f/:n', async (req, res) => {
          const nome = path.basename(req.params.n);
          const t = await fs.promises.readFile(path.join(BASE, `${nome}.txt`), 'utf8');  // QUI
          res.end(t);
        });
        """),
    "senza .. con join e di certo un testo": ("path", "..", """
        app.get('/f', (req, res) => {
          const n = String(req.query.n);
          if (n.includes('..')) return res.sendStatus(403);
          res.end(fs.readFileSync(path.join(BASE, n)));  // QUI
        });
        """),
    "espressione regolare per il nome": ("path", "espressione regolare", r"""
        app.get('/f/:n', (req, res) => {
          if (!/^[\w-]+$/.test(req.params.n)) return res.sendStatus(400);
          res.sendFile(path.join(BASE, req.params.n + '.json'));  // QUI
        });
        """),
    "sendFile con root": ("path", "root", """
        app.get('/f', (req, res) => { res.sendFile(String(req.query.n), { root: BASE }); });  // QUI
        """),
    "controllo in una funzione che lancia": ("path", "resti dentro la cartella", """
        function dentro(nome) {
          const p = path.resolve(BASE, nome);
          if (!p.startsWith(BASE + path.sep)) throw new Error('fuori dalla cartella');
          return p;
        }
        app.get('/f', (req, res) => { res.end(fs.readFileSync(dentro(String(req.query.n)))); });  // QUI
        """),
    "controllo in una funzione che risponde si' o no": ("path", "resti dentro la cartella", """
        const permesso = (p) => p.startsWith(BASE + path.sep);
        app.get('/f', (req, res) => {
          const p = path.resolve(BASE, String(req.query.n));
          if (!permesso(p)) return res.sendStatus(403);
          res.end(fs.readFileSync(p));  // QUI
        });
        """),
    # ------------------------------------------------------------------ query
    "parametri della query": ("sql", "scritto tutto nel codice", """
        app.get('/x', async (req, res) => { res.json(await db.query('select * from t where n = $1', [req.query.n])); });  // QUI
        """),
    "parseInt": ("sql", "parseInt", """
        app.get('/x', async (req, res) => {
          const n = parseInt(req.query.n, 10) || 20;
          res.json(await db.query(`select * from t limit ${n}`));  // QUI
        });
        """),
    "Number e isInteger": ("sql", "numeri", """
        app.get('/x', async (req, res) => {
          const id = Number(req.params.id);
          if (!Number.isInteger(id)) return res.sendStatus(400);
          res.json(await db.query('select * from t where id = ' + id));  // QUI
        });
        """),
    "isNaN sul dato": ("sql", "isNaN", """
        app.get('/x/:id', async (req, res) => {
          if (isNaN(req.params.id)) return res.sendStatus(400);
          res.json(await db.query('select * from t where id = ' + req.params.id));  // QUI
        });
        """),
    "elenco con includes": ("sql", "elenco fisso COLONNE", """
        const COLONNE = ['nome', 'data'];
        app.get('/x', async (req, res) => {
          const o = req.query.o;
          if (!COLONNE.includes(o)) return res.status(400).end();
          res.json(await db.query('select * from t order by ' + o));  // QUI
        });
        """),
    "elenco con includes e un valore di riserva": ("sql", "elenco fisso COLONNE", """
        const COLONNE = ['nome', 'data'];
        app.get('/x', async (req, res) => {
          const o = COLONNE.includes(req.query.o) ? req.query.o : 'nome';
          res.json(await db.query('select * from t order by ' + o));  // QUI
        });
        """),
    "elenco come Set": ("sql", "elenco fisso", """
        const COLONNE = new Set(['nome', 'data']);
        app.get('/x', async (req, res) => {
          if (!COLONNE.has(req.query.o)) return res.sendStatus(400);
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "elenco con indexOf": ("sql", "elenco fisso", """
        const COLONNE = ['nome', 'data'];
        app.get('/x', async (req, res) => {
          if (COLONNE.indexOf(req.query.o) === -1) return res.sendStatus(400);
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "tabella di valori scritti": ("sql", "elenco", """
        const COLONNE = { nome: 'nome', data: 'creato_il' };
        app.get('/x', async (req, res) => {
          const o = COLONNE[req.query.o] || 'nome';
          res.json(await db.query('select * from t order by ' + o));  // QUI
        });
        """),
    "switch": ("sql", "scritto", """
        app.get('/x', async (req, res) => {
          let o;
          switch (req.query.o) {
            case 'data': o = 'creato_il'; break;
            case 'nome': o = 'nome'; break;
            default: o = 'id';
          }
          res.json(await db.query('select * from t order by ' + o));  // QUI
        });
        """),
    "scelta fra due testi": ("sql", "scritto", """
        app.get('/x', async (req, res) => {
          const verso = req.query.verso === 'desc' ? 'desc' : 'asc';
          res.json(await db.query(`select * from t order by nome ${verso}`));  // QUI
        });
        """),
    "espressione regolare intera": ("sql", "espressione regolare", r"""
        app.get('/x', async (req, res) => {
          const o = String(req.query.o);
          if (!/^[a-z_]+$/i.test(o)) return res.sendStatus(400);
          res.json(await db.query('select * from t order by ' + o));  // QUI
        });
        """),
    "tutti numeri con map(Number)": ("sql", "numeri", """
        app.get('/x', async (req, res) => {
          const ids = String(req.query.ids).split(',').map(Number);
          res.json(await db.query(`select * from t where id in (${ids.join(',')})`));  // QUI
        });
        """),
    "segnaposto contati": ("sql", "scritto", """
        app.post('/x', async (req, res) => {
          const ids = req.body.ids;
          const posti = ids.map((_, i) => '$' + (i + 1)).join(',');
          res.json(await db.query(`select * from t where id in (${posti})`, ids));  // QUI
        });
        """),
    "una funzione chiamata sempre con dati controllati": ("sql", "elenco fisso", """
        const elenca = (o) => db.query('select * from t order by ' + o);  // QUI
        app.get('/x', async (req, res) => {
          if (!['nome', 'data'].includes(req.query.o)) return res.sendStatus(400);
          res.json(await elenca(req.query.o));
        });
        """),
    # ------------------------------------------------------------------ schemi
    "zod: enum": ("sql", "schema", """
        const { z } = require('zod');
        const Filtro = z.object({ o: z.enum(['nome', 'data']), n: z.coerce.number().int().max(100) });
        app.get('/x', async (req, res) => {
          const { o, n } = Filtro.parse(req.query);
          res.json(await db.query(`select * from t order by ${o} limit ${n}`));  // QUI
        });
        """),
    "zod: safeParse e data": ("sql", "schema", """
        const { z } = require('zod');
        const Filtro = z.object({ o: z.enum(['nome', 'data']) });
        app.get('/x', async (req, res) => {
          const esito = Filtro.safeParse(req.query);
          if (!esito.success) return res.status(400).json(esito.error);
          res.json(await db.query('select * from t order by ' + esito.data.o));  // QUI
        });
        """),
    "zod: safeParse e dato di partenza": ("sql", "schema", """
        const { z } = require('zod');
        const Filtro = z.object({ o: z.enum(['nome', 'data']) });
        app.get('/x', async (req, res) => {
          if (!Filtro.safeParse(req.query).success) return res.sendStatus(400);
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "zod: espressione regolare": ("sql", "espressione regolare", r"""
        const { z } = require('zod');
        app.get('/x', async (req, res) => {
          const o = z.string().regex(/^[a-z]+$/).parse(req.query.o);
          res.json(await db.query('select * from t order by ' + o));  // QUI
        });
        """),
    "joi: errore controllato": ("sql", "schema", """
        const Joi = require('joi');
        const schema = Joi.object({ o: Joi.string().valid('nome', 'data').required() });
        app.get('/x', async (req, res) => {
          const { error, value } = schema.validate(req.query);
          if (error) return res.status(400).end();
          res.json(await db.query('select * from t order by ' + value.o));  // QUI
        });
        """),
    "yup: validate con await": ("sql", "schema", """
        const yup = require('yup');
        const schema = yup.object({ o: yup.string().oneOf(['nome', 'data']).required() });
        app.get('/x', async (req, res) => {
          const f = await schema.validate(req.query);
          res.json(await db.query('select * from t order by ' + f.o));  // QUI
        });
        """),
    "express-validator: esito controllato": ("sql", "elenco fisso", """
        const { query, validationResult } = require('express-validator');
        app.get('/x', query('o').isIn(['nome', 'data']), async (req, res) => {
          const errori = validationResult(req);
          if (!errori.isEmpty()) return res.status(400).json({ errori: errori.array() });
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "express-validator: regole ed esito nel middleware": ("sql", "isInt", """
        const { param, validationResult } = require('express-validator');
        const controlla = (req, res, next) => {
          if (!validationResult(req).isEmpty()) return res.sendStatus(400);
          next();
        };
        app.get('/x/:id', [param('id').isInt()], controlla, async (req, res) => {
          res.json(await db.query('select * from t where id = ' + req.params.id));  // QUI
        });
        """),
    "ajv": ("sql", "schema", """
        const Ajv = require('ajv');
        const valida = new Ajv().compile({ type: 'object', properties: { o: { enum: ['nome', 'data'] } }, required: ['o'] });
        app.post('/x', async (req, res) => {
          if (!valida(req.body)) return res.sendStatus(400);
          res.json(await db.query('select * from t order by ' + req.body.o));  // QUI
        });
        """),
    # ------------------------------------------------------------------ middleware
    "middleware nella rotta": ("sql", "elenco fisso", """
        function controlla(req, res, next) {
          if (!['nome', 'data'].includes(req.query.o)) return res.sendStatus(400);
          next();
        }
        app.get('/x', controlla, async (req, res) => {
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "middleware con else": ("sql", "elenco fisso", """
        const controlla = (req, res, next) => ['nome', 'data'].includes(req.query.o) ? next() : res.sendStatus(400);
        app.get('/x', controlla, async (req, res) => {
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "middleware per tutte le rotte": ("sql", "elenco fisso", """
        app.use((req, res, next) => {
          if (!['nome', 'data'].includes(req.query.o)) return res.sendStatus(400);
          next();
        });
        app.get('/x', async (req, res) => {
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "middleware che rifiuta con next(errore)": ("sql", "elenco fisso", """
        function controlla(req, res, next) {
          if (!['nome', 'data'].includes(req.query.o)) return next(new Error('colonna sconosciuta'));
          return next();
        }
        app.get('/x', controlla, async (req, res) => {
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "middleware che lascia il valore in locals": ("sql", "elenco fisso", """
        function controlla(req, res, next) {
          if (!['nome', 'data'].includes(req.query.o)) return res.sendStatus(400);
          res.locals.ordine = req.query.o;
          next();
        }
        app.get('/x', controlla, async (req, res) => {
          res.json(await db.query('select * from t order by ' + res.locals.ordine));  // QUI
        });
        """),
    "middleware con lo schema": ("sql", "schema", """
        const { z } = require('zod');
        const valida = (schema) => (req, res, next) => {
          const esito = schema.safeParse(req.body);
          if (!esito.success) return res.status(400).json(esito.error);
          req.body = esito.data;
          next();
        };
        app.post('/x', valida(z.object({ o: z.enum(['nome', 'data']) })), async (req, res) => {
          res.json(await db.query('select * from t order by ' + req.body.o));  // QUI
        });
        """),
    "router.param": ("sql", "numero", """
        app.param('id', (req, res, next, id) => {
          if (!Number.isInteger(Number(id))) return res.sendStatus(400);
          next();
        });
        app.get('/x/:id', async (req, res) => {
          res.json(await db.query('select * from t where id = ' + req.params.id));  // QUI
        });
        """),
    "numero nel percorso della rotta": ("sql", "la rotta accetta", r"""
        app.get('/x/:id(\\d+)', async (req, res) => {
          res.json(await db.query('select * from t where id = ' + req.params.id));  // QUI
        });
        """),
    "funzione che avvolge e controlla prima": ("sql", "elenco fisso", """
        const protetta = (f) => async (req, res) => {
          if (!['nome', 'data'].includes(req.query.o)) return res.sendStatus(400);
          return f(req, res);
        };
        app.get('/x', protetta(async (req, res) => {
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        }));
        """),
    "controllo e poi asyncHandler": ("sql", "elenco fisso", """
        const asincrona = (f) => (req, res, next) => Promise.resolve(f(req, res, next)).catch(next);
        const controlla = (req, res, next) => ['nome', 'data'].includes(req.query.o) ? next() : res.sendStatus(400);
        app.get('/x', controlla, asincrona(async (req, res) => {
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        }));
        """),
    "route().all().get()": ("sql", "elenco fisso", """
        const controlla = (req, res, next) => ['nome', 'data'].includes(req.query.o) ? next() : res.sendStatus(400);
        app.route('/x').all(controlla).get(async (req, res) => {
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "schema di Fastify": ("sql", "schema", """
        const fastify = require('fastify')();
        fastify.get('/x', {
          schema: { querystring: { type: 'object', properties: { o: { type: 'string', enum: ['nome', 'data'] } }, required: ['o'] } },
        }, async (request, reply) => db.query('select * from t order by ' + request.query.o));  // QUI
        """),
    # ------------------------------------------------------------------ comandi
    "execFile con una lista": ("shell", "senza shell", """
        app.get('/x', (req, res) => { cp.execFile('ping', ['-c', '1', String(req.query.h)], (e, o) => res.end(o)); });  // QUI
        """),
    "numero in un comando": ("shell", "parseInt", """
        app.get('/x', (req, res) => { cp.exec('head -n ' + parseInt(req.query.n, 10) + ' reg.txt', (e, o) => res.end(o)); });  // QUI
        """),
    "nome del sito con sole lettere e punti": ("shell", "espressione regolare", r"""
        app.get('/x', (req, res) => {
          const h = String(req.query.h);
          if (!/^[a-z0-9][a-z0-9.]*$/.test(h)) return res.sendStatus(400);
          cp.exec('ping -c 1 ' + h, (e, o) => res.end(o));  // QUI
        });
        """),
    # ------------------------------------------------------------------ indirizzi
    "sito in un elenco": ("url", "elenco fisso SITI", """
        const SITI = ['api.example.org', 'dati.example.org'];
        app.get('/x', async (req, res) => {
          const u = new URL(String(req.query.u));
          if (!SITI.includes(u.hostname)) return res.sendStatus(400);
          res.json(await (await fetch(u)).json());  // QUI
        });
        """),
    "sito uguale a quello scritto": ("url", "scritto", """
        app.get('/x', async (req, res) => {
          const u = new URL(String(req.query.u));
          if (u.host !== 'api.example.org') return res.sendStatus(400);
          res.json(await (await fetch(u.href)).json());  // QUI
        });
        """),
    "comincia con il sito e la barra": ("url", "cominci con", """
        app.get('/x', async (req, res) => {
          const u = String(req.query.u);
          if (!u.startsWith('https://api.example.org/')) return res.sendStatus(400);
          res.json(await (await fetch(u)).json());  // QUI
        });
        """),
    "il sito e' scritto nel codice": ("url", "sito", """
        app.get('/x', async (req, res) => {
          res.json(await (await fetch(`https://api.example.org/v1/${encodeURIComponent(req.query.id)}`)).json());  // QUI
        });
        """),
    "tabella di indirizzi": ("url", "elenco", """
        const DOVE = { a: 'https://a.example.org/', b: 'https://b.example.org/' };
        app.get('/x', async (req, res) => {
          const u = DOVE[req.query.d];
          if (!u) return res.sendStatus(404);
          res.json(await (await fetch(u)).json());  // QUI
        });
        """),
    # ------------------------------------------------------------------ rinvii
    "rinvio in un elenco": ("redirect", "elenco fisso", """
        app.get('/x', (req, res) => {
          const d = ['/a', '/b'].includes(req.query.d) ? req.query.d : '/';
          res.redirect(d);  // QUI
        });
        """),
    "rinvio con l'inizio scritto": ("redirect", "sito", """
        app.get('/x', (req, res) => { res.redirect(302, '/cerca?q=' + encodeURIComponent(req.query.q)); });  // QUI
        """),
    # ------------------------------------------------------------------ pagine
    "escape-html": ("html", "caratteri speciali dell'HTML", """
        const escapeHtml = require('escape-html');
        app.get('/x', (req, res) => { res.send('<h1>' + escapeHtml(req.query.n) + '</h1>'); });  // QUI
        """),
    "escape scritto nel progetto": ("html", "", """
        const proteggi = (t) => String(t).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
        app.get('/x', (req, res) => { res.send(`<h1>${proteggi(req.query.n)}</h1>`); });  // QUI
        """),
    "DOMPurify": ("html", "toglie dalla pagina", """
        const DOMPurify = require('isomorphic-dompurify');
        app.post('/x', (req, res) => { res.send(`<div>${DOMPurify.sanitize(req.body.t)}</div>`); });  // QUI
        """),
    "risposta di solo testo": ("html", "testo semplice", """
        app.get('/x', (req, res) => { res.type('text/plain').send(String(req.query.n)); });  // QUI
        """),
    "numero nella pagina": ("html", "Number", """
        app.get('/x', (req, res) => { res.send(`<p>${Number(req.query.n)}</p>`); });  // QUI
        """),
    # ------------------------------------------------------------------ codice
    "modulo scelto da un elenco": ("code", "elenco fisso", """
        app.get('/x', (req, res) => {
          if (!['pdf', 'csv'].includes(req.query.f)) return res.sendStatus(400);
          res.json(require('./formati/' + req.query.f)());  // QUI
        });
        """),
    # ------------------------------------------------------------------ altri modi di scriverlo
    "fabbrica di controlli": ("sql", "elenco fisso", """
        const in_elenco = (elenco) => (x) => elenco.includes(x);
        const colonna = in_elenco(['nome', 'data']);
        app.get('/x', async (req, res) => {
          if (!colonna(req.query.o)) return res.sendStatus(400);
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "controllo che lancia, con await": ("sql", "elenco fisso", """
        const controlla = async (o) => { if (!['nome', 'data'].includes(o)) throw new Error('no'); };
        app.get('/x', async (req, res) => {
          await controlla(req.query.o);
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "try e catch che rifiuta": ("sql", "elenco fisso", """
        function controlla(o) { if (!['nome', 'data'].includes(o)) throw new Error('no'); return o; }
        app.get('/x', async (req, res) => {
          let o;
          try { o = controlla(req.query.o); } catch (e) { return res.sendStatus(400); }
          res.json(await db.query('select * from t order by ' + o));  // QUI
        });
        """),
    "metodo di una classe che controlla": ("sql", "elenco fisso", """
        class Elenchi {
          controlla(o) { if (!['nome', 'data'].includes(o)) throw new Error('no'); }
          async tutti(o) {
            this.controlla(o);
            return db.query('select * from t order by ' + o);  // QUI
          }
        }
        app.get('/x', async (req, res) => { res.json(await new Elenchi().tutti(req.query.o)); });
        """),
    "filter e join": ("sql", "elenco fisso", """
        app.get('/x', async (req, res) => {
          const colonne = String(req.query.c).split(',').filter(c => ['nome', 'data'].includes(c));
          res.json(await db.query('select ' + colonne.join(',') + ' from t'));  // QUI
        });
        """),
    "every su tutte le colonne": ("sql", "elenco fisso", """
        app.get('/x', async (req, res) => {
          const colonne = String(req.query.c).split(',');
          if (!colonne.every(c => ['nome', 'data'].includes(c))) return res.sendStatus(400);
          res.json(await db.query('select ' + colonne.join(',') + ' from t'));  // QUI
        });
        """),
    "validator: numero": ("sql", "isInt", """
        const validator = require('validator');
        app.get('/x', async (req, res) => {
          const id = String(req.query.id);
          if (!validator.isInt(id)) return res.sendStatus(400);
          res.json(await db.query('select * from t where id = ' + id));  // QUI
        });
        """),
    "zod: tutta la richiesta": ("sql", "schema", """
        const { z } = require('zod');
        const Forma = z.object({ query: z.object({ o: z.enum(['nome', 'data']) }), params: z.object({ id: z.string().uuid() }) });
        app.get('/x/:id', async (req, res) => {
          const { query } = Forma.parse({ query: req.query, params: req.params });
          res.json(await db.query('select * from t order by ' + query.o));  // QUI
        });
        """),
    "zod: solo un campo": ("sql", "schema", """
        const { z } = require('zod');
        const Ordine = z.enum(['nome', 'data']).default('nome');
        app.get('/x', async (req, res) => {
          const o = Ordine.parse(req.query.o);
          res.json(await db.query('select * from t order by ' + o));  // QUI
        });
        """),
    "yup: isValid con await": ("sql", "schema", """
        const yup = require('yup');
        const schema = yup.object({ o: yup.string().oneOf(['nome', 'data']) });
        app.get('/x', async (req, res) => {
          if (!(await schema.isValid(req.query))) return res.sendStatus(400);
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "joi nel middleware": ("sql", "schema", """
        const Joi = require('joi');
        const valida = (schema, parte) => (req, res, next) => {
          const { error } = schema.validate(req[parte]);
          if (error) return res.status(400).json({ errore: error.message });
          return next();
        };
        app.get('/x', valida(Joi.object({ o: Joi.string().valid('nome', 'data') }), 'query'), async (req, res) => {
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "express-validator: esegui tutte le regole": ("sql", "elenco fisso", """
        const { query, validationResult } = require('express-validator');
        const valida = (regole) => async (req, res, next) => {
          await Promise.all(regole.map(r => r.run(req)));
          if (validationResult(req).isEmpty()) return next();
          res.status(400).end();
        };
        app.get('/x', valida([query('o').isIn(['nome', 'data'])]), async (req, res) => {
          res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
        });
        """),
    "Fastify: preHandler": ("sql", "elenco fisso", """
        const fastify = require('fastify')();
        async function controlla(request, reply) {
          if (!['nome', 'data'].includes(request.query.o)) return reply.code(400).send();
        }
        fastify.get('/x', { preHandler: controlla }, async (request, reply) => {
          return db.query('select * from t order by ' + request.query.o);  // QUI
        });
        """),
    "Koa: middleware e rotta": ("sql", "elenco fisso", """
        const Router = require('@koa/router');
        const rotte = new Router();
        const controlla = async (ctx, next) => {
          if (!['nome', 'data'].includes(ctx.query.o)) ctx.throw(400);
          await next();
        };
        rotte.get('/x', controlla, async (ctx) => {
          ctx.body = await db.query('select * from t order by ' + ctx.query.o);  // QUI
        });
        """),
    "openExternal solo di un sito": ("external", "", """
        const { shell, ipcMain } = require('electron');
        ipcMain.handle('apri', (evento, u) => {
          const dove = new URL(u);
          if (dove.protocol !== 'https:' || dove.hostname !== 'example.org') throw new Error('no');
          return shell.openExternal(dove.href);  // QUI
        });
        """),
    "numero intero dal corpo": ("sql", "numero", """
        app.post('/x', async (req, res) => {
          const { id } = req.body;
          if (typeof id !== 'number') return res.sendStatus(400);
          res.json(await db.query('select * from t where id = ' + id));  // QUI
        });
        """),
    "maggiore di zero": ("sql", "numero", """
        app.get('/x', async (req, res) => {
          const n = req.query.n;
          if (!(n > 0 && n <= 100)) return res.sendStatus(400);
          res.json(await db.query('select * from t limit ' + n));  // QUI
        });
        """),
    "caratteri tolti con replace": ("path", "", """
        app.get('/f', (req, res) => {
          const n = String(req.query.n).replace(/[^a-zA-Z0-9_-]/g, '');
          res.sendFile(path.join(BASE, n + '.txt'));  // QUI
        });
        """),
    "innerHTML con DOMPurify": ("html", "toglie dalla pagina", """
        const DOMPurify = require('dompurify');
        function mostra(t) { document.getElementById('x').innerHTML = DOMPurify.sanitize(t); }  // QUI
        """),
}

ALTRI_FILE_BASTA = {
    "un altro programma accanto non conta": ("html", "", {
        "app.js": """
        const LIBRI = [{ id: 1, titolo: 'Pane' }, { id: 2, titolo: 'Meteo' }];
        const testo = (v) => String(v).replace(/[&<>"']/g, '');
        const voce = (b) => `<li><a href="/libri/${b.id}">${testo(b.titolo)}</a></li>`;
        app.get('/x', (req, res) => {
          const q = String(req.query.q ?? '');
          const scelti = LIBRI.filter((b) => b.titolo.includes(q));
          res.send(`<h1>${testo(q)}</h1><ul>${scelti.map(voce).join('')}</ul>`); // QUI
        });
        """,
        "altro.js": """
        const visti = [];
        for (const coda of [a, b]) {
          coda.on('uno', (x) => visti.push(x));
          coda.on('due', (x) => visti.push(x));
          coda.on('tre', (x) => visti.push(x));
          coda.on('quattro', (x) => visti.push(x));
        }
        """}),
    "Express 4 tiene cio' che si scrive": ("sql", "", {
        "app.js": """
            app.get('/x', async (req, res) => {
              req.query.n = parseInt(req.query.n, 10);
              res.json(await db.query('select * from t limit ' + req.query.n));  // QUI
            });
            """,
        "package.json": """
            {"name": "x", "private": true, "dependencies": {"express": "^4.18.0"}}
            """}),
    "TypeScript: controllo di un altro modulo": ("sql", "elenco fisso", {
        "app.ts": """
            import express, { Request, Response } from 'express';
            import { Pool } from 'pg';
            import { eColonna } from './colonne';
            const app = express();
            const db = new Pool();
            app.get('/x', async (req: Request, res: Response) => {
              const o = req.query.o as string;
              if (!eColonna(o)) { res.status(400).end(); return; }
              res.json(await db.query(`select * from t order by ${o}`));  // QUI
            });
            """,
        "colonne.ts": """
            const COLONNE = ['nome', 'data'] as const;
            export type Colonna = typeof COLONNE[number];
            export function eColonna(x: string): x is Colonna { return (COLONNE as readonly string[]).includes(x); }
            """}),
    "TypeScript: schema in un altro modulo": ("sql", "schema", {
        "app.ts": """
            import { Router } from 'express';
            import db from './db';
            import { valida } from './valida';
            import { Filtro } from './schemi';
            const rotte = Router();
            rotte.get('/x', valida({ query: Filtro }), async (req, res) => {
              res.json(await db.query(`select * from t order by ${req.query.o}`));  // QUI
            });
            export default rotte;
            """,
        "valida.ts": """
            import type { RequestHandler } from 'express';
            import { ZodSchema } from 'zod';
            export function valida(schemi: { query?: ZodSchema; body?: ZodSchema }): RequestHandler {
              return (req, res, next) => {
                try {
                  if (schemi.query) schemi.query.parse(req.query);
                  if (schemi.body) req.body = schemi.body.parse(req.body);
                  next();
                } catch (e) {
                  next(e);
                }
              };
            }
            """,
        "schemi.ts": """
            import { z } from 'zod';
            export const Filtro = z.object({ o: z.enum(['nome', 'data']) });
            """}),
    "controllo importato": ("path", "resti dentro la cartella", {
        "app.js": """
            const { risolvi } = require('./lib/percorsi');
            app.get('/f', (req, res) => { res.end(fs.readFileSync(risolvi(String(req.query.n)))); });  // QUI
            """,
        "lib/percorsi.js": """
            const path = require('path');
            const RADICE = path.resolve(__dirname, 'dati');
            function risolvi(nome) {
              const p = path.resolve(RADICE, nome);
              if (!p.startsWith(RADICE + path.sep)) throw new Error('fuori');
              return p;
            }
            module.exports = { risolvi };
            """}),
    "middleware importato": ("sql", "elenco fisso", {
        "app.js": """
            const { controlla } = require('./sicurezza');
            app.get('/x', controlla, async (req, res) => {
              res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
            });
            """,
        "sicurezza.js": """
            const COLONNE = ['nome', 'data'];
            exports.controlla = (req, res, next) => COLONNE.includes(req.query.o) ? next() : res.sendStatus(400);
            """}),
    "funzione della rotta registrata altrove": ("sql", "elenco fisso", {
        "app.js": """
            async function elenca(req, res) {
              res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
            }
            module.exports = { elenca };
            """,
        "rotte.js": """
            const express = require('express');
            const { elenca } = require('./app');
            const r = express.Router();
            const controlla = (req, res, next) => ['nome', 'data'].includes(req.query.o) ? next() : res.sendStatus(400);
            r.get('/x', controlla, elenca);
            module.exports = r;
            """}),
    "middleware dove si monta il router": ("sql", "elenco fisso", {
        "app.js": """
            const rotte = express.Router();
            rotte.get('/x', async (req, res) => {
              res.json(await db.query('select * from t order by ' + req.query.o));  // QUI
            });
            module.exports = rotte;
            """,
        "server.js": """
            const express = require('express');
            const rotte = require('./app');
            const controlla = (req, res, next) => ['nome', 'data'].includes(req.query.o) ? next() : res.sendStatus(400);
            const server = express();
            server.use('/a', controlla, rotte);
            """}),
}

# Gli elenchi che qualcuno cambia, e quelli solo letti.
NON_BASTA |= {f"elenco cambiato: {n}": ("sql", c) for n, c in JS_CAMBIANO.items()}
NON_BASTA |= {f"controllo cambiato: {n}": ("sql", c) for n, c in JS_ALTRO_CONTROLLO.items()}
BASTA |= {f"elenco letto: {n}": ("sql", "elenco fisso", c) for n, c in (JS_LEGGONO | JS_STESSO_CONTROLLO).items()}
ALTRI_FILE_NON_BASTA |= {f"elenco cambiato altrove: {n}": ("sql", {"app.js": a, "config.js": c, "altro.js": x})
                         for n, (a, c, x) in JS_CAMBIANO_ALTROVE.items()}
ALTRI_FILE_BASTA |= {f"elenco letto altrove: {n}": ("sql", "elenco fisso", {"app.js": a, "config.js": c, "altro.js": x})
                     for n, (a, c, x) in JS_LEGGONO_ALTROVE.items()}

# ------------------------------------------------------------------ espressioni regolari con un dato protetto
PROTEGGE = r"const SPECIALI = /[.*+?^${}()|[\]\\]/g;" + "\n" + r"const letterale = (t) => t.replace(SPECIALI, '\\$&');" + "\n"


def _cerca(modello, premessa=PROTEGGE):
    return ("regex", premessa + f"""app.get('/cerca', (req, res) => {{
  const q = String(req.query.q || '');
  const filtro = new RegExp({modello}, 'i'); // QUI
  res.json(['uno', 'due'].filter((v) => filtro.test(v)));
}});
""")


def _basta(motivo, caso):
    return (caso[0], motivo, caso[1])


NON_BASTA |= {
    "regex: il dato com'e'": _cerca("q"),
    "regex: protetto solo un pezzo": _cerca("letterale(q) + '|' + q"),
    "regex: un gruppo ripetuto attorno al dato": _cerca("`^(${letterale(q)})+$`"),
    "regex: scritta tutta nel codice": _cerca("'(a+)+$'"),
    "regex: solo il primo segno": _cerca("letterale(q)", PROTEGGE.replace("/g;", "/;")),
    "regex: manca la barra": _cerca("letterale(q)", PROTEGGE.replace(r"\\]/g", "]/g")),
    "regex: mancano le graffe": _cerca("letterale(q)", PROTEGGE.replace("{}", "")),
    "regex: la classe al contrario": _cerca("letterale(q)", PROTEGGE.replace("/[.", "/[^.")),
    "regex: segni tolti e poi rimessi": _cerca("decodeURIComponent(letterale(q))"),
}
BASTA |= {
    "regex: segni protetti a mano": _basta("espressioni regolari", _cerca("letterale(q)")),
    "regex: dentro un modello": _basta("espressioni regolari", _cerca("`^${letterale(q.trim().slice(0, 60))}`")),
    "regex: segni protetti da una libreria": _basta("escape-string-regexp", _cerca("letterale(q)", "const letterale = require('escape-string-regexp');\n")),
    "regex: solo lettere": _basta("controllato", _cerca("`^${/^[a-z]+$/.test(q) ? q : 'a'}`")),
}


# ------------------------------------------------------------------ sendFile con le opzioni in una variabile
def _manda(opzioni, chiama="res.sendFile(file, opzioni, (e) => { if (e) next(e); });"):
    return ("path", f"""
app.get('/scarica', (req, res, next) => {{
  const {{ file }} = req.query;
  {opzioni}
  {chiama} // QUI
}});
""")


NON_BASTA |= {
    "sendFile: opzioni senza root": _manda("const opzioni = { dotfiles: 'deny' };"),
    "sendFile: root scelta da fuori": _manda("const opzioni = { root: req.query.dove };"),
    "sendFile: root cambiata dopo": _manda("const opzioni = { root: BASE };\n  opzioni.root = req.query.dove;"),
    "sendFile: opzioni di qualcun altro": _manda("const opzioni = req.app.locals.opzioni;"),
    "sendFile: root solo su una strada": _manda("let opzioni = { root: BASE };\n  if (req.query.tutto) opzioni = {};"),
    "sendFile: un altro file": _manda("const opzioni = { root: BASE };", "res.sendFile(path.join(BASE, file), (e) => { if (e) next(opzioni); });"),
}
BASTA |= {
    "sendFile: root in una variabile": _basta("root", _manda("const opzioni = { root: BASE, dotfiles: 'deny' };")),
    "sendFile: root scritta nel codice": _basta("root", _manda("const opzioni = { root: '/srv/manuali' };", "res.sendFile(file, opzioni);")),
}


# ------------------------------------------------------------------ calcoli e percorsi di un indirizzo controllato
def _conto(controllo, corpo):
    return ("code", f"""
app.get('/conto', (req, res) => {{
  const f = String(req.query.f || '');
  if ({controllo}) return res.sendStatus(400);
  res.json(new Function({corpo})()); // QUI
}});
""")


def _anteprima(controllo, indirizzo):
    return ("url", f"""
app.get('/anteprima', async (req, res) => {{
  const u = new URL(String(req.query.u));
  if ({controllo}) return res.sendStatus(400);
  res.send(await (await fetch({indirizzo})).text()); // QUI
}});
""")


NON_BASTA |= {
    "calcolo: con le lettere": _conto(r"!/^[\w+\-*/(). ]+$/.test(f)", "'\"use strict\"; return (' + f + ')'"),
    "calcolo: dentro un testo": _conto(r"!/^[\d+\-*/(). ]+$/.test(f)", "'\"use strict\"; return alert(' + f + ')'"),
    "percorso: di un sito non controllato": _anteprima("u.protocol !== 'https:'", "`https://api.example.com${u.pathname}`"),
    "percorso: la query al suo posto": _anteprima("u.hostname !== 'api.example.com'", "`https://api.example.com${u.searchParams.get('p')}`"),
}
BASTA |= {
    "calcolo: con use strict": _basta("espressione regolare", _conto(r"!/^[\d+\-*/(). ]+$/.test(f)", "'\"use strict\"; return (' + f + ')'")),
    "percorso: del sito controllato": _basta("sito", _anteprima("u.hostname !== 'api.example.com'", "`https://api.example.com${u.pathname}`")),
}


# ------------------------------------------------------------------ una connessione che controlla dove arriva davvero
_RETI = "'0.0.0.0', '127.0.0.0', '10.0.0.0', '172.16.0.0', '192.168.0.0', '169.254.0.0'"


def _collega(controllo="if (trovati.some((i) => interne.check(i.address, 'ipv4'))) return fatto(new Error('no'));", *, reti=_RETI,
             famiglia="{ family: 4, all: true }", prima="if (errore) return fatto(errore);", numeri="if (net.isIP(u.hostname)) return res.sendStatus(400);",
             opzioni="const opzioni = { lookup: risolvi };", chiama="https.get(u, opzioni, (r) => r.pipe(res));", dopo="", qui="// QUI"):
    return ("url", f"""
const dns = require('dns');
const net = require('net');
const https = require('https');
const axios = require('axios');
const interne = new net.BlockList();
for (const rete of [{reti}]) interne.addSubnet(rete, 8, 'ipv4');
function risolvi(host, scelte, fatto) {{
  dns.lookup(host, {famiglia}, (errore, trovati) => {{
    {prima}
    {controllo}
    return fatto(null, trovati);
  }});
}}
app.get('/leggi', (req, res) => {{
  const u = new URL(String(req.query.u));
  {numeri}
  {opzioni}
  {chiama} {qui}
}});
{dopo}
""")


_SCARICA = """
function sito(testo) {
  const u = new URL(String(testo));
  if (net.isIP(u.hostname)) throw new Error('no');
  return u;
}
function scarica(dove, res) {
  https.get(dove, { lookup: risolvi }, (r) => r.pipe(res)); // QUI
}
app.get('/a', (req, res) => scarica(sito(req.query.u), res));
"""


BASTA |= {
    "lookup: numeri guardati da chi chiama": _basta("lookup", _collega(dopo=_SCARICA, qui="")),
    "lookup: rifiuta le reti interne": _basta("lookup", _collega()),
    "lookup: un indirizzo solo": _basta("lookup", _collega("if (interne.check(trovati)) return fatto(new Error('no'));", famiglia="4")),
    "lookup: opzioni scritte li'": _basta("lookup", _collega(opzioni="", chiama="https.get(u, { lookup: risolvi }, (r) => r.pipe(res));")),
    "lookup: con un'altra condizione": _basta("lookup", _collega("if (!trovati.length || trovati.some((i) => interne.check(i.address))) return fatto(new Error('no'));")),
}
NON_BASTA |= {
    "lookup: nessun controllo": _collega(""),
    "lookup: scrive e va avanti": _collega("if (trovati.some((i) => interne.check(i.address))) console.log('interno');"),
    "lookup: al contrario": _collega("if (!trovati.some((i) => interne.check(i.address))) return fatto(new Error('no'));"),
    "lookup: tutti invece di uno": _collega("if (trovati.every((i) => interne.check(i.address))) return fatto(new Error('no'));"),
    "lookup: servono due cose insieme": _collega("if (scelte.stretto && trovati.some((i) => interne.check(i.address))) return fatto(new Error('no'));"),
    "lookup: manca una rete": _collega(reti="'0.0.0.0', '127.0.0.0', '10.0.0.0', '172.16.0.0', '192.168.0.0'"),
    "lookup: manca 0.0.0.0": _collega(reti="'127.0.0.0', '10.0.0.0', '172.16.0.0', '192.168.0.0', '169.254.0.0'"),
    "lookup: consegna lo stesso": _collega("if (trovati.some((i) => interne.check(i.address))) return fatto(null, trovati);"),
    "lookup: famiglia cambiata": _collega(famiglia="{ family: 4, ...scelte, all: true }"),
    "lookup: opzioni con altro dentro": _collega(opzioni="const opzioni = { lookup: risolvi, ...req.body };"),
    "lookup: numeri guardati in un'altra pagina": _collega(numeri="", dopo="app.get('/ip', (req, res) => res.json(net.isIP(String(req.query.ip))));"),
    "lookup: opzioni di un'altra funzione": _collega(dopo="""
function scarica(dove, opzioni, res) {
  if (net.isIP(dove.hostname)) return;
  https.get(dove, opzioni, (r) => r.pipe(res)); // QUI
}
app.get('/altro', (req, res) => scarica(new URL(String(req.query.u)), {}, res));
""", qui=""),
    "lookup: una chiamata senza controllo dei numeri": _collega(dopo=_SCARICA + "app.get('/b', (req, res) => scarica(new URL(String(req.query.u)), res));", qui=""),
    "lookup: anche IPv6, controllato no": _collega("if (trovati.some((i) => interne.check(i.address))) return fatto(new Error('no'));", famiglia="{ all: true }"),
    "lookup: famiglia sbagliata": _collega("if (trovati.some((i) => interne.check(i.address, 'ipv6'))) return fatto(new Error('no'));"),
    "lookup: esce prima del controllo": _collega(prima="if (scelte.all) return fatto(null, trovati);"),
    "lookup: siti scritti come numero": _collega(numeri=""),
    "lookup: opzioni cambiate dopo": _collega(opzioni="const opzioni = { lookup: risolvi }; opzioni.lookup = dns.lookup;"),
    "lookup: segue i rinvii": _collega(chiama="axios.get(u.href, opzioni).then((r) => res.send(r.data));"),
    "lookup: quella di Node": _collega(opzioni="const opzioni = { lookup: dns.lookup };"),
}
