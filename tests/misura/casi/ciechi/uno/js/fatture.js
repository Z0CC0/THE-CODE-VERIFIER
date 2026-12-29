const express = require('express');
const { query } = require('express-validator');
const sqlite3 = require('sqlite3');

const app = express();
const db = new sqlite3.Database('fatture.db');

const controlli = [query('anno').isInt({ min: 2000, max: 2100 })];

app.get('/fatture', controlli, (req, res) => {
  const anno = req.query.anno;
  const sql = 'SELECT numero, totale FROM fatture WHERE anno = ' + anno;
  db.all(sql, (err, righe) => {
    if (err) {
      return res.status(500).json({ errore: 'lettura fallita' });
    }
    res.json(righe);
  });
});

app.listen(3000);
