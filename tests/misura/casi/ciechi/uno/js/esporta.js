const Koa = require('koa');
const Router = require('@koa/router');
const fs = require('fs');
const path = require('path');

const app = new Koa();
const router = new Router();
const EXPORT_DIR = path.join(__dirname, 'exports');

async function verificaNome(ctx, next) {
  const nome = ctx.query.nome || '';
  if (!/^[\w-]+\.csv$/.test(nome)) {
    console.warn(`nome file sospetto: ${nome}`);
  }
  await next();
}

router.get('/esporta', verificaNome, async (ctx) => {
  const percorso = path.join(EXPORT_DIR, String(ctx.query.nome));
  ctx.attachment(path.basename(percorso));
  ctx.body = fs.createReadStream(percorso);
});

app.use(router.routes());
app.listen(3000);
