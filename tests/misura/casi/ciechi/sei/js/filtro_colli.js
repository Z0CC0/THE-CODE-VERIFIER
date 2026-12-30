import Fastify from 'fastify';

const fastify = Fastify();

const CAMPI = new Set(['peso', 'altezza', 'larghezza', 'profondita', 'giacenza']);
const OPERATORI = new Map([
  ['maggiore', '>'],
  ['almeno', '>='],
  ['minore', '<'],
  ['uguale', '==='],
]);

const colli = [
  { codice: 'C-001', peso: 12.5, altezza: 40, larghezza: 30, profondita: 30, giacenza: 4 },
  { codice: 'C-002', peso: 3.2, altezza: 15, larghezza: 20, profondita: 10, giacenza: 61 },
  { codice: 'C-003', peso: 27, altezza: 80, larghezza: 60, profondita: 60, giacenza: 1 },
];

function traduci({ campo, operatore, valore }) {
  const segno = OPERATORI.get(operatore);
  const numero = Number(valore);
  if (!CAMPI.has(campo) || segno === undefined || !Number.isFinite(numero)) {
    throw Object.assign(new Error('Condizione non valida'), { statusCode: 400 });
  }
  return `(collo.${campo} ${segno} ${numero})`;
}

// Compilare una volta sola e' molto piu' rapido che interpretare le condizioni collo per collo.
function compila(condizioni, unione) {
  const corpo = condizioni.map(traduci).join(unione === 'almeno-una' ? ' || ' : ' && ');
  return new Function('collo', `return ${corpo};`);
}

const schema = {
  body: {
    type: 'object',
    required: ['condizioni'],
    properties: {
      unione: { type: 'string' },
      condizioni: { type: 'array', minItems: 1, maxItems: 10, items: { type: 'object' } },
    },
  },
};

fastify.post('/colli/filtro', { schema }, async (request) => {
  const { condizioni, unione } = request.body;
  const filtro = compila(condizioni, unione);
  return { colli: colli.filter((collo) => filtro(collo)) };
});

await fastify.listen({ port: 3101, host: '127.0.0.1' });
