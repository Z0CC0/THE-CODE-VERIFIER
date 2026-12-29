const Koa = require('koa');
const Router = require('@koa/router');
const { koaBody } = require('koa-body');
const { randomUUID } = require('node:crypto');
const fs = require('node:fs/promises');
const path = require('node:path');

const router = new Router();
const DESTINAZIONE = '/var/spese/ricevute';

router.post('/ricevute', koaBody(), async (ctx) => {
  const { contenuto, titolo } = ctx.request.body;
  if (typeof contenuto !== 'string' || contenuto.length > 2_000_000) {
    ctx.throw(400, 'contenuto mancante o troppo grande');
  }
  const nome = `${randomUUID()}.bin`;
  await fs.writeFile(path.join(DESTINAZIONE, nome), Buffer.from(contenuto, 'base64'));
  ctx.status = 201;
  ctx.body = { nome, titolo };
});

const app = new Koa();
app.use(router.routes());

module.exports = app;
