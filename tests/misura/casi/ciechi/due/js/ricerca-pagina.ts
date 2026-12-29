import Fastify from 'fastify';

export const app = Fastify();

function pulisci(testo: string): string {
  return testo.replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

app.get<{ Querystring: { q?: string } }>('/ricerca', async (richiesta, risposta) => {
  const q = pulisci(richiesta.query.q ?? '');
  const pagina = `<!doctype html>
<form action="/ricerca">
  <input type="text" name="q" value="${q}">
  <button type="submit">Cerca</button>
</form>`;
  risposta.type('text/html; charset=utf-8');
  return pagina;
});
