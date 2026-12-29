const express = require('express');
const fs = require('fs');

const app = express();

app.get('/temi', (req, res) => {
  const nome = String(req.query.nome).replace(/\.\.\//g, '');
  fs.readFile(`temi/${nome}`, 'utf8', (errore, testo) => {
    if (errore) return res.sendStatus(404);
    return res.type('text/css').send(testo);
  });
});
