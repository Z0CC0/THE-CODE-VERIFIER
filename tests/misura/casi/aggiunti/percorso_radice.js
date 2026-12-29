const express = require('express');
const path = require('path');

const app = express();

app.get('/immagini/:nome', (req, res) => {
  res.sendFile(req.params.nome, { root: path.join(__dirname, 'immagini') });
});
