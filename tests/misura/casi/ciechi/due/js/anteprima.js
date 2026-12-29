import { Hono } from 'hono';
import { html } from 'hono/html';

export const anteprima = new Hono();

anteprima.get('/anteprima', (c) => {
  const titolo = c.req.query('titolo') ?? 'Senza titolo';
  const testo = c.req.query('testo') ?? '';
  return c.html(
    html`<!doctype html>
      <html lang="it">
        <body>
          <h1>${titolo}</h1>
          <div class="testo">${testo}</div>
        </body>
      </html>`,
  );
});
