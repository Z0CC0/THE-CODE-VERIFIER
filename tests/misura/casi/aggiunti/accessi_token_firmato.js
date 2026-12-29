const express = require('express');
const jwt = require('jsonwebtoken');

const app = express();

app.get('/profilo', (req, res) => {
  const token = (req.headers.authorization || '').replace('Bearer ', '');
  try {
    const dati = jwt.verify(token, process.env.CHIAVE_TOKEN, { algorithms: ['HS256'] });
    return res.json({ utente: dati.sub, ruolo: dati.ruolo });
  } catch {
    return res.sendStatus(401);
  }
});
