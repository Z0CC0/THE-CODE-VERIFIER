'use strict';

const Koa = require('koa');
const Router = require('@koa/router');

const HOST = 'www.example.com';
const VERSIONI = new Set(['2026-01', '2026-07']);

const app = new Koa();
const router = new Router();

function destinazione(valore, predefinita = `https://${HOST}/`) {
  if (typeof valore !== 'string') return predefinita;
  let indirizzo;
  try {
    indirizzo = new URL(valore, predefinita);
  } catch {
    return predefinita;
  }
  if (indirizzo.protocol !== 'https:' || indirizzo.host !== HOST) {
    return predefinita;
  }
  return indirizzo.href;
}

// Il visitatore ha letto l'informativa: si torna alla pagina da cui veniva.
router.get('/informativa/:versione/letta', (ctx) => {
  const { versione } = ctx.params;
  if (!VERSIONI.has(versione)) {
    ctx.throw(404, 'versione inesistente');
  }
  ctx.status = 303;
  ctx.redirect(destinazione(ctx.query.da));
});

router.get('/informativa/versioni', (ctx) => {
  ctx.body = { versioni: [...VERSIONI] };
});

app.use(router.routes()).use(router.allowedMethods());

module.exports = app;
