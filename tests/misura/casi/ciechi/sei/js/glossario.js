const Koa = require('koa');
const Router = require('@koa/router');
const voci = require('./dati/glossario.json');

const app = new Koa();
const router = new Router({ prefix: '/glossario' });

const SPECIALI = /[.*+?^${}()|[\]\\]/g;

/** Cerca il testo all'inizio di una parola, senza badare a maiuscole e minuscole. */
function cercatore(testo) {
  const letterale = testo.replace(SPECIALI, '\\$&').replace(/\s+/g, '\\s+');
  return new RegExp(`(?:^|[\\s'(])${letterale}`, 'iu');
}

function classifica(voce, espressione) {
  if (espressione.test(voce.termine)) return 2;
  return espressione.test(voce.definizione) ? 1 : 0;
}

router.get('/', (ctx) => {
  const testo = String(ctx.query.q ?? '').trim();
  if (testo.length < 2 || testo.length > 60) {
    ctx.throw(400, 'Scrivi da 2 a 60 caratteri');
  }
  const espressione = cercatore(testo);
  const trovate = voci
    .map((voce) => ({ voce, peso: classifica(voce, espressione) }))
    .filter(({ peso }) => peso > 0)
    .sort((a, b) => b.peso - a.peso || a.voce.termine.localeCompare(b.voce.termine, 'it'))
    .slice(0, 40);
  ctx.body = { ricerca: testo, voci: trovate.map(({ voce }) => voce) };
});

app.use(router.routes());
app.use(router.allowedMethods());

module.exports = app;
