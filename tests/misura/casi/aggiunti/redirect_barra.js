const express = require('express');

const app = express();

app.get('/entra', (req, res) => {
  const poi = String(req.query.poi || '/');
  res.redirect(poi.startsWith('/') ? poi : '/');
});
