const express = require('express');
const escapeHtml = require('escape-html');

const app = express();

app.get('/cerca', (req, res) => {
  const q = escapeHtml(String(req.query.q || ''));
  const pagina = [
    '<!doctype html>',
    '<form action="/cerca">',
    `  <input type="text" name="q" value=${q}>`,
    '  <button>Cerca</button>',
    '</form>',
    `<p>Hai cercato: ${q}</p>`,
  ].join('\n');
  res.type('html').send(pagina);
});

app.listen(3000);
