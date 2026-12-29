const express = require('express');

const app = express();
const SITI = new Set(['immagini.example.com', 'cdn.example.com']);

app.get('/anteprima', async (req, res) => {
  let indirizzo;
  try {
    indirizzo = new URL(req.query.indirizzo);
  } catch {
    return res.sendStatus(400);
  }
  if (indirizzo.protocol !== 'https:' || !SITI.has(indirizzo.hostname)) {
    return res.sendStatus(400);
  }
  const risposta = await fetch(indirizzo, { redirect: 'error' });
  return res.json({ tipo: risposta.headers.get('content-type') });
});
