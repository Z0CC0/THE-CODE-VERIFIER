const express = require('express');

const app = express();
const SERVIZIO = 'https://meteo.example.com/v2';

app.get('/meteo', async (req, res) => {
  const citta = encodeURIComponent(String(req.query.citta || 'Roma'));
  const risposta = await fetch(`${SERVIZIO}/citta/${citta}/oggi`);
  res.json(await risposta.json());
});
