const express = require('express');

const app = express();
app.use(express.text());

app.post('/importa', (req, res) => {
  try {
    const dati = JSON.parse(req.body);
    res.json({ voci: Object.keys(dati).length });
  } catch {
    res.sendStatus(400);
  }
});
