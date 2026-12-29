const Koa = require('koa');
const Router = require('@koa/router');
const knex = require('knex')({ client: 'pg', connection: process.env.DATABASE_URL });

const app = new Koa();
const router = new Router();

router.get('/teams/:team/members', async (ctx) => {
  const { team } = ctx.params;
  const role = ctx.query.role || 'member';
  const result = await knex.raw(
    `select u.id, u.display_name from users u
     join memberships m on m.user_id = u.id
     where m.team_slug = ? and m.role = '${role}'`,
    [team]
  );
  ctx.body = result.rows;
});

app.use(router.routes());
app.listen(3000);
