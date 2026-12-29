const express = require('express');
const { query, validationResult, matchedData } = require('express-validator');

const router = express.Router();
const PAGES = ['/dashboard', '/profile', '/orders', '/support'];

router.get('/continue', query('to').isString().isIn(PAGES), (req, res) => {
  const result = validationResult(req);
  if (!result.isEmpty()) {
    return res.redirect('/dashboard');
  }
  const { to } = matchedData(req);
  res.redirect(303, to);
});

module.exports = router;
