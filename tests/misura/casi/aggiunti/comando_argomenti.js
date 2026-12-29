const express = require('express');
const { execFile } = require('child_process');

const app = express();
const FORMATI = { piccola: '200x200', grande: '1200x1200' };

app.post('/miniatura/:id', (req, res) => {
  const misura = FORMATI[req.query.misura] || FORMATI.piccola;
  const id = parseInt(req.params.id, 10) || 0;
  execFile('convert', [`caricati/${id}.png`, '-resize', misura, `miniature/${id}.png`], (errore) => {
    res.sendStatus(errore ? 500 : 204);
  });
});
