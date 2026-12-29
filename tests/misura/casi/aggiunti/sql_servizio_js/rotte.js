const express = require('express');
const { Libri } = require('./libri');

const app = express();
const libri = new Libri();

app.get('/libri', async (req, res, next) => {
  try {
    res.json(await libri.elenco(req.query.ordina));
  } catch (errore) {
    next(errore);
  }
});

module.exports = app;
