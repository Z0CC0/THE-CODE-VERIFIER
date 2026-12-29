import Fastify from 'fastify';
import Database from 'better-sqlite3';

const fastify = Fastify({ logger: true });
const db = new Database('game.db');

const schema = {
  querystring: {
    type: 'object',
    additionalProperties: false,
    properties: {
      by: { type: 'string', enum: ['score', 'wins', 'played_at'], default: 'score' },
    },
  },
};

fastify.get<{ Querystring: { by: string } }>('/leaderboard', { schema }, async (request) => {
  const { by } = request.query;
  return db.prepare(`SELECT player, score, wins FROM results ORDER BY ${by} DESC LIMIT 25`).all();
});

fastify.listen({ port: 3000 });
