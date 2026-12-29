const express = require('express');
const { spawn } = require('child_process');

const app = express();

app.get('/registro', (req, res) => {
  const figlio = spawn(`tail -n 50 registri/${req.query.nome}.log`, { shell: true });
  res.type('text/plain');
  figlio.stdout.pipe(res);
});
