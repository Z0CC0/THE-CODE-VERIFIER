const express = require('express');
const { Pool } = require('pg');

const app = express();
const db = new Pool();

const soloFra = (campo, ammessi) => (req, res, next) => {
  if (!ammessi.includes(req.query[campo])) {
    return res.status(400).json({ errore: `${campo} non valido` });
  }
  next();
};

app.get('/prodotti', soloFra('ordina', ['nome', 'prezzo']), async (req, res) => {
  const { rows } = await db.query(`SELECT nome, prezzo FROM prodotti ORDER BY ${req.query.ordina}`);
  res.json(rows);
});
