const express = require('express');
const mysql = require('mysql2/promise');

const pool = mysql.createPool({ uri: process.env.DATABASE_URL });
const app = express();
app.use(express.json());

async function hostRegistrato(indirizzo) {
  const { hostname } = new URL(indirizzo);
  const [righe] = await pool.query('SELECT 1 FROM partner WHERE host = ? LIMIT 1', [hostname]);
  return righe.length > 0;
}

async function inoltra(indirizzo, evento) {
  const risposta = await fetch(indirizzo, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(evento),
  });
  return { stato: risposta.status, testo: (await risposta.text()).slice(0, 2000) };
}

app.post('/inoltra', async (req, res, next) => {
  const { indirizzo, evento } = req.body;
  try {
    if (!hostRegistrato(indirizzo)) {
      return res.status(403).json({ errore: 'partner non registrato' });
    }
    return res.json(await inoltra(indirizzo, evento));
  } catch (errore) {
    return next(errore);
  }
});

module.exports = app;
