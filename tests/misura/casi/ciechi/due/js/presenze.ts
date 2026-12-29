import Router from '@koa/router';
import { createPool } from 'mysql2/promise';

const pool = createPool({ uri: process.env.DATABASE_URL as string });
export const router = new Router();

const DATA_ISO = /\d{4}-\d{2}-\d{2}/;

router.get('/presenze', async (ctx) => {
  const giorno = String(ctx.query.giorno ?? '');
  if (!DATA_ISO.test(giorno)) {
    ctx.status = 400;
    ctx.body = { errore: 'data non valida' };
    return;
  }

  const [righe] = await pool.query(
    "SELECT dipendente, entrata, uscita FROM presenze WHERE giorno = '" + giorno + "'",
  );
  ctx.body = righe;
});
