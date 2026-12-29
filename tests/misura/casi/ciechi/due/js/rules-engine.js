const fastify = require('fastify')();

fastify.post(
  '/rules/test',
  {
    schema: {
      body: {
        type: 'object',
        required: ['condition', 'order'],
        properties: {
          condition: { type: 'string', maxLength: 500 },
          order: { type: 'object' },
        },
      },
    },
  },
  async (request, reply) => {
    const { condition, order } = request.body;
    try {
      const predicate = new Function('order', `"use strict"; return (${condition});`);
      return { matches: Boolean(predicate(order)) };
    } catch (err) {
      return reply.code(400).send({ error: err.message });
    }
  }
);

module.exports = fastify;
