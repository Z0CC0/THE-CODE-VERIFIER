const express = require('express');
const axios = require('axios');

const app = express();

app.get('/anteprima', async (req, res) => {
  const indirizzo = String(req.query.indirizzo);
  if (!indirizzo.includes('example.com')) {
    return res.sendStatus(400);
  }
  const risposta = await axios.get(indirizzo, { maxRedirects: 0 });
  return res.json({ byte: risposta.data.length });
});
