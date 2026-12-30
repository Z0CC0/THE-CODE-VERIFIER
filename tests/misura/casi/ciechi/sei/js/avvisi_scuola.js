// Avvisi del portale della scuola: si segna la lettura e si torna alla pagina di prima.
const fastify = require('fastify')();

const PORTALE = 'https://scuola.example.com';

const avvisi = new Map([
  [1, { titolo: 'Uscita anticipata', letture: 0 }],
  [2, { titolo: 'Colloqui di dicembre', letture: 0 }],
]);

function paginaInterna(valore) {
  let indirizzo;
  try {
    indirizzo = new URL(valore, PORTALE);
  } catch {
    return '/avvisi';
  }
  if (indirizzo.origin !== PORTALE) return '/avvisi';
  return indirizzo.pathname + indirizzo.search;
}

const schema = {
  params: { type: 'object', properties: { id: { type: 'integer' } } },
  querystring: {
    type: 'object',
    properties: { torna: { type: 'string', maxLength: 300, default: '/avvisi' } },
  },
};

fastify.get('/avvisi', async () => [...avvisi.values()]);

fastify.get('/avvisi/:id/letto', { schema }, async (request, reply) => {
  const avviso = avvisi.get(request.params.id);
  if (!avviso) return reply.code(404).send({ errore: 'Avviso sconosciuto' });
  avviso.letture += 1;
  return reply.redirect(paginaInterna(request.query.torna), 303);
});

fastify.listen({ port: 3106, host: '127.0.0.1' });
