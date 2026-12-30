// Anteprima degli inviti alle visite guidate: il testo lo scrive chi organizza.
const Koa = require('koa');
const Router = require('@koa/router');
const bodyParser = require('koa-bodyparser');
const ejs = require('ejs');

const INVITO = ejs.compile(`<!doctype html>
<html lang="it">
<head><meta charset="utf-8"><title>Invito</title></head>
<body>
  <h1><%= oggetto %></h1>
  <% for (const riga of righe) { %><p><%= riga %></p>
  <% } %>
</body>
</html>`);

const visite = new Map([
  ['17', { titolo: 'Il museo di notte', giorno: '14 marzo', guida: 'la conservatrice' }],
  ['18', { titolo: 'Restauro dal vivo', giorno: '2 aprile', guida: 'il laboratorio' }],
]);

function riempi(testo, valori) {
  return testo.replace(/\{\{\s*(\w+)\s*\}\}/g, (segnaposto, nome) =>
    Object.hasOwn(valori, nome) ? valori[nome] : segnaposto,
  );
}

const router = new Router();

router.post('/visite/:id/invito', (ctx) => {
  const visita = visite.get(ctx.params.id);
  ctx.assert(visita, 404);
  const { oggetto, testo } = ctx.request.body;
  ctx.assert(typeof oggetto === 'string' && typeof testo === 'string', 400);
  ctx.assert(oggetto.length <= 150 && testo.length <= 5000, 400);

  const invito = riempi(`${oggetto}\n${testo}`, visita).split(/\r?\n/);
  ctx.type = 'html';
  ctx.body = INVITO({ oggetto: invito[0], righe: invito.slice(1) });
});

const app = new Koa();
app.use(bodyParser());
app.use(router.routes());

module.exports = app;
