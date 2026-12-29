const fastify = require('fastify')();
const sqlite3 = require('sqlite3');

const db = new sqlite3.Database('game.db');

const escapeQuotes = (value) => String(value).replace(/'/g, "''");

fastify.get('/leaderboard', (request, reply) => {
  const season = escapeQuotes(request.query.season || '1');
  const region = escapeQuotes(request.query.region || 'eu');

  db.all(
    `SELECT player, score FROM results WHERE season = ${season} AND region = '${region}' ORDER BY score DESC`,
    (err, rows) => {
      if (err) {
        reply.code(500).send({ error: 'query failed' });
        return;
      }
      reply.send(rows);
    }
  );
  return reply;
});

module.exports = fastify;
