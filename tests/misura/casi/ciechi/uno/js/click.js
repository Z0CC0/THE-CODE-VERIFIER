const Koa = require('koa');
const Router = require('@koa/router');

const app = new Koa();
const router = new Router();

router.get('/out', (ctx) => {
  const url = String(ctx.query.url || '/');
  if (url.startsWith('http://') || url.startsWith('javascript:')) {
    ctx.throw(400, 'link non consentito');
  }
  console.info('click in uscita', url);
  ctx.redirect(url);
});

app.use(router.routes());
app.listen(3000);
