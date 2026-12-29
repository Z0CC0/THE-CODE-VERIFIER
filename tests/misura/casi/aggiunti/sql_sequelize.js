const express = require('express');
const { Sequelize } = require('sequelize');

const app = express();
const db = new Sequelize('postgres://localhost/negozio');

app.get('/clienti', async (req, res) => {
  const citta = String(req.query.citta).replace("'", "''");
  const righe = await db.query(`SELECT nome FROM clienti WHERE citta = '${citta}'`);
  res.json(righe);
});
