const express = require('express');

const app = express();
app.use(express.json());
const impostazioni = new Map();

app.post('/impostazioni', (req, res) => {
  const { gruppo, nome, valore } = req.body;
  if (!impostazioni.has(gruppo)) impostazioni.set(gruppo, new Map());
  impostazioni.get(gruppo).set(nome, valore);
  res.sendStatus(204);
});
