const fastify = require('fastify')();
const fs = require('node:fs');
const path = require('node:path');

const MEDIA = '/data/media';

fastify.get('/media', async (request, reply) => {
  const raw = String(request.query.path || '');
  if (raw.includes('..') || path.isAbsolute(raw)) {
    return reply.code(400).send({ error: 'invalid path' });
  }
  const relative = decodeURIComponent(raw);
  const file = path.join(MEDIA, relative);
  if (!fs.existsSync(file)) {
    return reply.code(404).send({ error: 'missing' });
  }
  return reply.type('application/octet-stream').send(fs.createReadStream(file));
});

module.exports = fastify;
