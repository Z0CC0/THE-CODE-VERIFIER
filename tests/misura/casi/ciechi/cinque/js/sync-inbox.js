'use strict';

const fastify = require('fastify')({ bodyLimit: 256 * 1024 });

// Values that JSON cannot carry travel as { "$type": "...", "value": ... }
const REVIVERS = new Map([
  ['date', (value) => {
    const date = new Date(String(value));
    if (Number.isNaN(date.getTime())) throw new TypeError('bad date');
    return date;
  }],
  ['set', (value) => {
    if (!Array.isArray(value)) throw new TypeError('bad set');
    return new Set(value);
  }],
  ['cents', (value) => {
    if (!/^-?\d{1,15}$/.test(String(value))) throw new TypeError('bad amount');
    return BigInt(value);
  }],
]);

function revive(key, node) {
  if (node === null || typeof node !== 'object' || !Object.hasOwn(node, '$type')) return node;
  const build = REVIVERS.get(node.$type);
  if (!build) throw new TypeError(`unknown type for ${key}`);
  return build(node.value);
}

function readEntry(text) {
  const entry = JSON.parse(text, revive);
  if (!(entry?.createdAt instanceof Date) || !(entry.tags instanceof Set)) {
    throw new TypeError('incomplete entry');
  }
  return {
    createdAt: entry.createdAt,
    tags: [...entry.tags].filter((tag) => typeof tag === 'string'),
    amount: typeof entry.amount === 'bigint' ? entry.amount : 0n,
  };
}

fastify.post('/sync/entries', async (request, reply) => {
  if (typeof request.body !== 'string') {
    return reply.code(415).send({ message: 'Send the entry as text/plain' });
  }
  try {
    const entry = readEntry(request.body);
    return {
      day: entry.createdAt.toISOString().slice(0, 10),
      tags: entry.tags.sort(),
      amount: entry.amount.toString(),
    };
  } catch {
    return reply.code(422).send({ message: 'Entry not readable' });
  }
});

module.exports = fastify;
