'use strict';

const express = require('express');

const app = express();

const PRODUCTS = [
  { id: 1, name: 'Desk lamp', price: 39 },
  { id: 2, name: 'Floor lamp', price: 89 },
  { id: 3, name: 'Office chair', price: 149 },
];

function readFilters(query) {
  return {
    term: String(query.term ?? '').slice(0, 100),
    sort: query.sort === 'price' ? 'price' : 'name',
    page: Math.max(1, Number.parseInt(query.page, 10) || 1),
  };
}

function search({ term, sort }) {
  return PRODUCTS
    .filter((product) => product.name.toLowerCase().includes(term.toLowerCase()))
    .sort((a, b) => (a[sort] > b[sort] ? 1 : -1));
}

function page(state) {
  // the client app picks up the state and renders the list
  return `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Shop</title></head>
<body>
<div id="app"></div>
<script>window.__INITIAL_STATE__ = ${JSON.stringify(state)};</script>
<script src="/assets/shop.js"></script>
</body>
</html>`;
}

app.use('/assets', express.static('assets'));

app.get('/shop', (req, res) => {
  const filters = readFilters(req.query);
  res.type('html').send(page({ filters, products: search(filters) }));
});

app.listen(3007, '127.0.0.1');
