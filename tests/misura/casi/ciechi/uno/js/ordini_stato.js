const express = require('express');
const mysql = require('mysql2');

const app = express();
app.use(express.urlencoded({ extended: false }));
const db = mysql.createConnection({ host: 'localhost', user: 'app', database: 'ordini' });

function proteggi(valore) {
  return String(valore).replace("'", "''");
}

app.post('/ordini/cerca', (req, res) => {
  const stato = proteggi(req.body.stato);
  db.query(`SELECT id, cliente, totale FROM ordini WHERE stato = '${stato}'`, (err, righe) => {
    if (err) return res.sendStatus(500);
    res.json(righe);
  });
});

app.listen(3000);
