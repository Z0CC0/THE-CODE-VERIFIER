const express = require('express');
const jwt = require('jsonwebtoken');

const app = express();

app.get('/profilo', (req, res) => {
  const token = (req.headers.authorization || '').replace('Bearer ', '');
  const dati = jwt.decode(token);
  if (!dati) return res.sendStatus(401);
  return res.json({ utente: dati.sub, ruolo: dati.ruolo });
});
