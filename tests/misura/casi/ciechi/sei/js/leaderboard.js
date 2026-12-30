const express = require('express');
const knex = require('knex')({
  client: 'pg',
  connection: process.env.DATABASE_URL,
  pool: { min: 0, max: 10 },
});

const app = express();

const PAGE_SIZE = 25;

function requestedPage(query) {
  const page = Number.parseInt(query.page, 10);
  return Number.isInteger(page) && page > 0 ? page : 1;
}

function seasonRanking(season, page) {
  return knex('scores')
    .select('player', 'points')
    .whereRaw(`season = '${season}'`)
    .orderBy('points', 'desc')
    .limit(PAGE_SIZE)
    .offset((page - 1) * PAGE_SIZE);
}

app.get('/leaderboard/:season', async (req, res, next) => {
  const page = requestedPage(req.query);
  try {
    const rows = await seasonRanking(req.params.season, page);
    res.json({
      season: req.params.season,
      page,
      players: rows.map((row, i) => ({
        rank: (page - 1) * PAGE_SIZE + i + 1,
        ...row,
      })),
    });
  } catch (err) {
    next(err);
  }
});

app.listen(3111, '127.0.0.1');
