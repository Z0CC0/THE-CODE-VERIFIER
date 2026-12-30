'use strict';

const Koa = require('koa');
const Router = require('@koa/router');
const { bodyParser } = require('@koa/bodyparser');

const ESPRESSIONE = /^[0-9+\-*/ ().]{1,80}$/;

const app = new Koa();
const router = new Router({ prefix: '/calcolatrice' });

function calcola(testo) {
  const funzione = new Function(`"use strict"; return (${testo});`);
  const risultato = funzione();
  if (typeof risultato !== 'number' || !Number.isFinite(risultato)) {
    throw new RangeError('risultato non numerico');
  }
  return Math.round(risultato * 1e6) / 1e6;
}

router.post('/', (ctx) => {
  const { espressione } = ctx.request.body ?? {};
  if (typeof espressione !== 'string' || !ESPRESSIONE.test(espressione)) {
    ctx.throw(400, 'usa solo numeri, parentesi e i quattro operatori');
  }
  try {
    ctx.body = { espressione, risultato: calcola(espressione) };
  } catch {
    ctx.status = 422;
    ctx.body = { errore: 'espressione non calcolabile' };
  }
});

app.use(bodyParser({ enableTypes: ['json'] }));
app.use(router.routes());
app.use(router.allowedMethods());

module.exports = app;
