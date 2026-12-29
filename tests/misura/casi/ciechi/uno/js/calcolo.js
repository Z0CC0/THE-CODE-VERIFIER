const express = require('express');

const app = express();

const SOLO_ARITMETICA = /^[0-9+\-*/().\s]+$/;

app.get('/calcolo', (req, res) => {
  const formula = String(req.query.formula || '');
  if (formula.length > 60 || !SOLO_ARITMETICA.test(formula)) {
    return res.status(400).json({ errore: 'sono ammessi solo numeri e operatori' });
  }
  try {
    res.json({ risultato: eval(formula) });
  } catch {
    res.status(400).json({ errore: 'formula non valida' });
  }
});

app.listen(3000);
