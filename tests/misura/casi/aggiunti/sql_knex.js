const express = require('express');
const knex = require('knex')({ client: 'pg' });

const app = express();

app.get('/clienti', async (req, res) => {
  const righe = await knex.raw(`select * from clienti where citta = '${req.query.citta}'`);
  res.json(righe.rows);
});
