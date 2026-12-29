const express = require('express');
const ejs = require('ejs');

const app = express();

const modello = ejs.compile(`
<article>
  <h2><%= prodotto %></h2>
  <p>Nota del cliente: <%= nota %></p>
</article>
`);

app.get('/scheda', (req, res) => {
  const html = modello({
    prodotto: String(req.query.prodotto || 'Senza nome'),
    nota: String(req.query.nota || ''),
  });
  res.type('html').send(html);
});

app.listen(3000);
