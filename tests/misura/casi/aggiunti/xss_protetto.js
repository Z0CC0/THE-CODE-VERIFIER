const express = require('express');

const app = express();
const CAMBI = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
const proteggi = (testo) => String(testo).replace(/[&<>"']/g, (c) => CAMBI[c]);

app.get('/saluto', (req, res) => {
  res.send(`<!doctype html><p>Ciao <b>${proteggi(req.query.nome)}</b></p>`);
});
