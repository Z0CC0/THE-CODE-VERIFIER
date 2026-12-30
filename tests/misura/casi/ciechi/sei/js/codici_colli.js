// Lettura dei codici dei colli in arrivo (lettori diversi mettono separatori diversi).
import Fastify from 'fastify';

const app = Fastify({ bodyLimit: 128 * 1024 });

const LUNGHEZZA_MASSIMA = 64;
const FORMATO = /^([A-Z0-9]+[-\/ ]?)+$/;

const arrivi = [];

function normalizza(codice) {
  return codice.trim().toUpperCase();
}

function controlla(codice) {
  if (codice.length === 0 || codice.length > LUNGHEZZA_MASSIMA) {
    return 'lunghezza non valida';
  }
  if (!FORMATO.test(codice)) {
    return 'formato non riconosciuto';
  }
  return null;
}

const schema = {
  body: {
    type: 'object',
    required: ['corriere', 'codici'],
    properties: {
      corriere: { type: 'string', maxLength: 40 },
      codici: { type: 'array', maxItems: 200, items: { type: 'string' } },
    },
  },
};

app.post('/arrivi', { schema }, async (request, reply) => {
  const { corriere, codici } = request.body;
  const scartati = [];
  for (const grezzo of codici) {
    const codice = normalizza(grezzo);
    const motivo = controlla(codice);
    if (motivo) scartati.push({ codice: grezzo.slice(0, LUNGHEZZA_MASSIMA), motivo });
    else arrivi.push({ corriere, codice: codice.replace(/[-\/ ]/g, ''), ora: Date.now() });
  }
  return reply.code(201).send({ registrati: codici.length - scartati.length, scartati });
});

await app.listen({ port: 3110, host: '127.0.0.1' });
