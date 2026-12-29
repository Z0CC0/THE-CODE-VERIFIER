const express = require('express');
const { exec } = require('child_process');

const app = express();
const HOSTNAME = /^[a-z0-9.-]+$/i;

app.get('/rete/percorso', (req, res) => {
  const host = String(req.query.host || '');

  if (req.query.verifica === 'si') {
    if (!HOSTNAME.test(host)) {
      return res.status(400).send('host non valido');
    }
  }

  exec(`traceroute -m 15 ${host}`, { timeout: 20000 }, (err, stdout) => {
    if (err) return res.status(500).send('comando fallito');
    res.type('text/plain').send(stdout);
  });
});

app.listen(3000);
