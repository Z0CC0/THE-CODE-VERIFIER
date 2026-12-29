import { Hono } from 'hono';
import { readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';

const RADICE = '/srv/newsletter/modelli';
export const modelli = new Hono();

modelli.put('/modelli/:nome{.+}', async (c) => {
  const destinazione = path.resolve(RADICE, decodeURIComponent(c.req.param('nome')));
  if (!destinazione.startsWith(RADICE)) {
    return c.json({ errore: 'percorso non valido' }, 400);
  }
  const testo = await c.req.text();
  await writeFile(destinazione, testo, 'utf8');
  return c.json({ salvato: true });
});

modelli.get('/modelli', async (c) => {
  const indice = await readFile(path.join(RADICE, 'indice.json'), 'utf8');
  return c.body(indice, 200, { 'content-type': 'application/json' });
});
