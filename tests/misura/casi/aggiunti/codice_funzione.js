const express = require('express');

const app = express();
app.use(express.json());

app.post('/calcola', (req, res) => {
  const calcola = new Function('x', `return ${req.body.formula}`);
  res.json({ risultato: calcola(Number(req.body.x)) });
});
