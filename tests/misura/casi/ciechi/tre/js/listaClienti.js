const express = require('express');
const mysql = require('mysql2/promise');

const pool = mysql.createPool({
  host: process.env.DB_HOST,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: 'gestionale',
});

function leggiOpzioni(query) {
  return {
    citta: query.citta || 'Torino',
    ordine: query.ordine || 'cognome',
  };
}

async function caricaClienti(opzioni) {
  const sql =
    'SELECT id, nome, cognome, citta FROM clienti WHERE citta = ? ORDER BY ' + opzioni.ordine;
  const [righe] = await pool.query(sql, [opzioni.citta]);
  return righe;
}

const app = express();

app.get('/clienti', async (req, res, next) => {
  try {
    const clienti = await caricaClienti(leggiOpzioni(req.query));
    res.json({ totale: clienti.length, clienti });
  } catch (errore) {
    next(errore);
  }
});

module.exports = app;
