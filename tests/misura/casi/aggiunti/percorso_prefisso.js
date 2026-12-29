const express = require('express');
const fs = require('fs/promises');
const path = require('path');

const app = express();
const BASE = path.resolve('documenti');

app.get('/documenti', async (req, res) => {
  const pieno = path.resolve(BASE, String(req.query.nome));
  if (!pieno.startsWith(BASE)) {
    res.sendStatus(403);
    return;
  }
  res.type('text/plain').send(await fs.readFile(pieno, 'utf8'));
});
