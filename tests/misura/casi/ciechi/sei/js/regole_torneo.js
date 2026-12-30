// Punteggi dei tornei: ogni organizzatore scrive la propria regola in JavaScript.
const vm = require('node:vm');
const Koa = require('koa');
const Router = require('@koa/router');
const bodyParser = require('koa-bodyparser');

const app = new Koa();
const router = new Router();

const partite = new Map([
  ['101', { punti: 40, turni: 12, vinta: true }],
  ['102', { punti: 25, turni: 9, vinta: false }],
]);

function tiraDado(facce) {
  return 1 + Math.floor(Math.random() * facce);
}

function applicaRegola(regola, partita) {
  // la regola vede solo questi nomi: niente require, niente process
  const ambiente = Object.create(null);
  ambiente.punti = partita.punti;
  ambiente.turni = partita.turni;
  ambiente.vinta = partita.vinta;
  ambiente.tiraDado = tiraDado;
  const contesto = vm.createContext(ambiente);
  return vm.runInContext(`"use strict"; (${regola})`, contesto, { timeout: 100 });
}

router.post('/partite/:id/punteggio', (ctx) => {
  const partita = partite.get(ctx.params.id);
  ctx.assert(partita, 404, 'Partita sconosciuta');
  const { regola } = ctx.request.body;
  ctx.assert(typeof regola === 'string' && regola.length <= 500, 400, 'Regola non valida');
  try {
    ctx.body = { id: ctx.params.id, punteggio: Number(applicaRegola(regola, partita)) };
  } catch (err) {
    ctx.throw(422, `Errore nella regola: ${err.name}`);
  }
});

app.use(bodyParser());
app.use(router.routes()).use(router.allowedMethods());

app.listen(3100, '127.0.0.1');
