const express = require('express');
const { exec } = require('child_process');

const app = express();
const NOME = /^[\w-]+$/;

app.get('/registro', (req, res) => {
  const nome = String(req.query.nome);
  if (!NOME.test(nome)) {
    res.status(400).end();
    return;
  }
  exec(`tail -n 50 registri/${nome}.log`, (errore, testo) => {
    res.type('text/plain').send(errore ? 'non trovato' : testo);
  });
});
