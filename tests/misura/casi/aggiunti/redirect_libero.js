const express = require('express');

const app = express();

app.get('/entra', (req, res) => {
  res.redirect(req.query.poi || '/');
});
