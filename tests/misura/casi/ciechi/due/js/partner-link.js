const Koa = require('koa');
const Router = require('@koa/router');
const yup = require('yup');

const router = new Router();

const querySchema = yup.object({
  partner: yup.string().oneOf(['store', 'academy', 'community']).required(),
});

router.get('/out', async (ctx) => {
  let data;
  try {
    data = await querySchema.validate(ctx.query);
  } catch (err) {
    ctx.status = 400;
    ctx.body = { error: err.message };
    return;
  }
  ctx.redirect(`https://${data.partner}.example.com/welcome`);
});

const app = new Koa();
app.use(router.routes());

module.exports = app;
