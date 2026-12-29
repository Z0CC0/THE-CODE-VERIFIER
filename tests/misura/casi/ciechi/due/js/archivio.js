import Router from '@koa/router';
import { exec } from 'node:child_process';
import { promisify } from 'node:util';

const esegui = promisify(exec);
export const router = new Router();

const PROIBITI = [';', '&', '|', '\n', '>', '<'];

router.get('/archivio/elenco', async (ctx) => {
  const archivio = String(ctx.query.archivio ?? '');
  if (PROIBITI.some((simbolo) => archivio.includes(simbolo))) {
    ctx.throw(400, 'nome non ammesso');
  }
  const { stdout } = await esegui(`unzip -l "/srv/archivi/${archivio}"`);
  ctx.body = { contenuto: stdout.split('\n') };
});
