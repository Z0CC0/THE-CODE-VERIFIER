const express = require('express');

const app = express();
const proteggi = (testo) => String(testo).replace('<', '&lt;').replace('>', '&gt;');

app.get('/saluto', (req, res) => {
  res.send(`<!doctype html><p>Ciao <b>${proteggi(req.query.nome)}</b></p>`);
});
