const express = require('express');
const cookieParser = require('cookie-parser');
const serialize = require('node-serialize');

const app = express();
app.use(cookieParser());

app.get('/preferenze', (req, res) => {
  if (!req.cookies.prefs) {
    return res.json({ tema: 'chiaro' });
  }
  const testo = Buffer.from(req.cookies.prefs, 'base64').toString('utf8');
  const preferenze = serialize.unserialize(testo);
  res.json({ tema: preferenze.tema || 'chiaro' });
});

app.listen(3000);
