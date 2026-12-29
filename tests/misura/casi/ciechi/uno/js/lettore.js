const express = require('express');
const fs = require('fs/promises');
const path = require('path');

const app = express();
const CAPITOLI = path.join(__dirname, 'capitoli');

app.get('/leggi', async (req, res) => {
  const grezzo = String(req.query.capitolo || '');
  if (grezzo.includes('..') || grezzo.startsWith('/')) {
    return res.status(400).send('Capitolo non valido');
  }
  const nome = decodeURIComponent(grezzo);
  try {
    const testo = await fs.readFile(path.join(CAPITOLI, nome), 'utf8');
    res.type('text/plain').send(testo);
  } catch {
    res.status(404).send('Capitolo non trovato');
  }
});

app.listen(3000);
