const express = require('express');

const app = express();
const ORIGINE = 'https://app.example.com';

function destinazioneInterna(valore) {
  try {
    const url = new URL(valore, ORIGINE);
    return url.origin === ORIGINE ? url.href : null;
  } catch {
    return null;
  }
}

app.get('/esci', (req, res) => {
  res.clearCookie('sid');
  const meta = destinazioneInterna(String(req.query.poi || '/'));
  res.redirect(meta || ORIGINE);
});

app.listen(3000);
