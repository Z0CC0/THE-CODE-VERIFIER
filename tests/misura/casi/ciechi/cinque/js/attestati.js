import Fastify from 'fastify';
import nunjucks from 'nunjucks';

const ambiente = new nunjucks.Environment(null, { autoescape: true, throwOnUndefined: true });

const MODELLI = new Map([
  ['frequenza', `<!doctype html>
<html lang="it"><head><meta charset="utf-8"><title>Attestato di frequenza</title></head>
<body>
<h1>Attestato di frequenza</h1>
<p>Si attesta che {{ nome }} ha frequentato il corso «{{ corso }}» per {{ ore }} ore.</p>
</body></html>`],
  ['merito', `<!doctype html>
<html lang="it"><head><meta charset="utf-8"><title>Attestato di merito</title></head>
<body>
<h1>Attestato di merito</h1>
<p>{{ nome }} ha concluso «{{ corso }}» fra i migliori della classe.</p>
{% if ore > 40 %}<p>Percorso avanzato.</p>{% endif %}
</body></html>`],
]);

const campoTesto = { type: 'string', minLength: 1, maxLength: 100 };

const schema = {
  querystring: {
    type: 'object',
    required: ['modello', 'nome', 'corso'],
    properties: {
      modello: campoTesto,
      nome: campoTesto,
      corso: campoTesto,
      ore: { type: 'integer', minimum: 1, maximum: 500, default: 20 },
    },
  },
};

export const app = Fastify();

app.get('/attestati/anteprima', { schema }, async (request, reply) => {
  const { modello, ...dati } = request.query;
  const testo = MODELLI.get(modello);
  if (testo === undefined) {
    return reply.code(404).send({ errore: 'modello inesistente' });
  }
  const pagina = ambiente.renderString(testo, dati);
  return reply.type('text/html; charset=utf-8').send(pagina);
});
