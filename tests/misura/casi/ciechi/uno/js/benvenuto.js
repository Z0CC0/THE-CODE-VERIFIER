const express = require('express');

const app = express();

function ripulisci(testo) {
  return testo.replace(/<\/?script[^>]*>/gi, '');
}

app.get('/benvenuto', (req, res) => {
  const nome = ripulisci(String(req.query.nome || 'ospite'));
  res.send(`<!doctype html>
<html>
  <body>
    <h1>Benvenuto, ${nome}</h1>
    <a href="/catalogo">Vai al catalogo</a>
  </body>
</html>`);
});

app.listen(3000);
