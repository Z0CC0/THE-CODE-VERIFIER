const Koa = require('koa');
const Router = require('@koa/router');
const Database = require('better-sqlite3');

const db = new Database('rubrica.db');
const router = new Router();

const CAMPI = new Map([
  ['nome', 'nome_completo'],
  ['citta', 'citta'],
  ['azienda', 'ragione_sociale'],
]);

router.get('/contatti/cerca', (ctx) => {
  const colonna = CAMPI.get(ctx.query.campo);
  if (!colonna) {
    ctx.throw(400, 'campo sconosciuto');
  }
  const righe = db
    .prepare(`SELECT id, nome_completo, telefono FROM contatti WHERE ${colonna} LIKE ?`)
    .all(`${ctx.query.valore || ''}%`);
  ctx.body = { righe };
});

const app = new Koa();
app.use(router.routes());

module.exports = app;
