const express = require('express');
const fs = require('fs');
const path = require('path');

const app = express();
const NOME_TEMA = /[a-z0-9-]+/i;

app.get('/theme', (req, res) => {
  const theme = String(req.query.name || 'light');
  if (!NOME_TEMA.test(theme)) {
    return res.status(400).json({ error: 'invalid theme' });
  }
  const file = path.join(__dirname, 'themes', theme);
  fs.readFile(file, 'utf8', (err, css) => {
    if (err) return res.status(404).json({ error: 'not found' });
    res.type('text/css').send(css);
  });
});

app.listen(3000);
