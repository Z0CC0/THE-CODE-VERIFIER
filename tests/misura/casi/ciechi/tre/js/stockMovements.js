const Router = require('@koa/router');
const Koa = require('koa');
const mysql = require('mysql2/promise');

const pool = mysql.createPool({ uri: process.env.DATABASE_URL });

function positiveInt(value, fallback, max) {
  const number = Number.parseInt(value, 10);
  if (!Number.isInteger(number) || number < 1) return fallback;
  return Math.min(number, max);
}

async function movements(warehouse, limit, page) {
  const [rows] = await pool.query(
    `SELECT id, sku, quantity, moved_at
       FROM stock_movements
      WHERE warehouse_id = ${warehouse}
      ORDER BY moved_at DESC
      LIMIT ${limit} OFFSET ${(page - 1) * limit}`,
  );
  return rows;
}

const router = new Router();

router.get('/warehouses/:id/movements', async (ctx) => {
  const warehouse = positiveInt(ctx.params.id, 1, 9999);
  const limit = positiveInt(ctx.query.limit, 50, 200);
  const page = positiveInt(ctx.query.page, 1, 10000);
  ctx.body = { warehouse, page, movements: await movements(warehouse, limit, page) };
});

const app = new Koa();
app.use(router.routes()).use(router.allowedMethods());

module.exports = app;
