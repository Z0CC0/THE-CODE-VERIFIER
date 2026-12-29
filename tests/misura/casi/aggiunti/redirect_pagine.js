const express = require('express');

const app = express();
const PAGINE = { profilo: '/profilo', ordini: '/ordini?mese=ultimo' };

app.get('/entra', (req, res) => {
  const poi = Object.hasOwn(PAGINE, req.query.poi) ? PAGINE[req.query.poi] : '/';
  res.redirect(poi);
});
