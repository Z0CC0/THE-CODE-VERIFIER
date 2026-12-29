const express = require('express');

const router = express.Router();
const SITE = 'https://www.example.com';

router.post('/login/complete', express.urlencoded({ extended: false }), (req, res) => {
  if (!req.session.userId) {
    return res.redirect('/login');
  }
  const next = req.body.next;
  if (next && next.startsWith(SITE)) {
    return res.redirect(next);
  }
  res.redirect('/home');
});

module.exports = router;
