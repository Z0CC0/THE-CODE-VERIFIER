'use strict';

const Koa = require('koa');
const Router = require('@koa/router');
const mysql = require('mysql2/promise');

const pool = mysql.createPool(process.env.DATABASE_URL);
const router = new Router({ prefix: '/clienti' });

async function fatturePerCliente(clienteId, anno) {
  let sql = `SELECT numero, emessa_il, totale, pagata FROM fatture WHERE cliente_id = ${clienteId}`;
  if (anno) {
    sql += ` AND YEAR(emessa_il) = ${anno}`;
  }
  const [righe] = await pool.query(`${sql} ORDER BY emessa_il DESC`);
  return righe;
}

function riassumi(fatture) {
  return fatture.reduce(
    (conto, fattura) => {
      conto.totale += Number(fattura.totale);
      if (!fattura.pagata) conto.daPagare += Number(fattura.totale);
      return conto;
    },
    { totale: 0, daPagare: 0 },
  );
}

router.get('/:id/fatture', async (ctx) => {
  const fatture = await fatturePerCliente(ctx.params.id, ctx.query.anno);
  ctx.body = { fatture, riepilogo: riassumi(fatture) };
});

const app = new Koa();
app.use(router.routes());
app.use(router.allowedMethods());
app.listen(3004, '127.0.0.1');
