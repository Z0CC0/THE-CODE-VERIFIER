import Koa from 'koa';
import Router from '@koa/router';

const sale = [
  { numero: 1, nome: 'Egizi', piano: 0 },
  { numero: 4, nome: 'Bronzi antichi', piano: 0 },
  { numero: 12, nome: 'Strumenti scientifici', piano: 1 },
  { numero: 21, nome: 'Fotografia', piano: 2 },
];

const cornice = (titolo, corpo) => `<!doctype html>
<html lang="it">
<head><meta charset="utf-8"><title>${titolo}</title></head>
<body>
<form action="/sale"><input name="cerca" placeholder="Cerca una sala"><button>Cerca</button></form>
${corpo}
</body>
</html>`;

function trovaSale(testo) {
  const ricerca = testo.toLowerCase();
  return sale.filter((s) => s.nome.toLowerCase().includes(ricerca));
}

function risultati(testo, trovate) {
  if (trovate.length === 0) {
    return `<p>Nessuna sala trovata per <em>${testo}</em>.</p>`;
  }
  const righe = trovate.map((s) => `<li>Sala ${s.numero}: ${s.nome} (piano ${s.piano})</li>`);
  return `<ul>${righe.join('')}</ul>`;
}

const router = new Router();

router.get('/sale', (ctx) => {
  const { cerca = '' } = ctx.query;
  const testo = String(cerca).trim();
  ctx.type = 'html';
  ctx.body = cornice('Sale del museo', risultati(testo, trovaSale(testo)));
});

const app = new Koa();
app.use(router.routes());
app.listen(3113, '127.0.0.1');
