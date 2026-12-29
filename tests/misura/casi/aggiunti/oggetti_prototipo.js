const express = require('express');

const app = express();
app.use(express.json());
const impostazioni = {};

app.post('/impostazioni', (req, res) => {
  const { gruppo, nome, valore } = req.body;
  impostazioni[gruppo] = impostazioni[gruppo] || {};
  impostazioni[gruppo][nome] = valore;
  res.sendStatus(204);
});
