const Koa = require('koa');
const Router = require('@koa/router');

const router = new Router();

router.get('/tracking/:code', (ctx) => {
  const code = ctx.params.code;
  const note = ctx.query.note ?? '';

  ctx.body = {
    code,
    note,
    message: `Shipment ${code} is being processed`,
    checkedAt: new Date().toISOString(),
  };
});

const app = new Koa();
app.use(router.routes());
app.use(router.allowedMethods());

module.exports = app;
