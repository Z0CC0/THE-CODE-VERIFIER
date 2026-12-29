import Fastify from 'fastify';
import Ajv, { JSONSchemaType } from 'ajv';
import { spawn } from 'node:child_process';

interface Misure {
  larghezza: number;
  altezza: number;
}

const schema: JSONSchemaType<Misure> = {
  type: 'object',
  properties: {
    larghezza: { type: 'integer', minimum: 16, maximum: 2000 },
    altezza: { type: 'integer', minimum: 16, maximum: 2000 },
  },
  required: ['larghezza', 'altezza'],
  additionalProperties: false,
};

const valida = new Ajv().compile(schema);
export const app = Fastify();

app.post('/miniature', async (richiesta, risposta) => {
  const corpo = richiesta.body;
  if (!valida(corpo)) {
    return risposta.code(422).send({ errori: valida.errors });
  }
  const processo = spawn('convert', [
    '/srv/foto/copertina.jpg',
    '-resize',
    `${corpo.larghezza}x${corpo.altezza}`,
    'jpg:-',
  ]);
  return risposta.type('image/jpeg').send(processo.stdout);
});
