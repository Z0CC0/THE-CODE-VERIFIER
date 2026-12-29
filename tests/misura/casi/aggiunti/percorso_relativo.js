const express = require('express');
const fs = require('fs/promises');
const path = require('path');

const app = express();
const BASE = path.resolve('documenti');

function dentro(nome) {
  const pieno = path.resolve(BASE, nome);
  const relativo = path.relative(BASE, pieno);
  if (relativo.startsWith('..') || path.isAbsolute(relativo)) {
    throw new Error('percorso non valido');
  }
  return pieno;
}

app.get('/documenti', async (req, res) => {
  try {
    res.type('text/plain').send(await fs.readFile(dentro(String(req.query.nome)), 'utf8'));
  } catch {
    res.sendStatus(404);
  }
});
