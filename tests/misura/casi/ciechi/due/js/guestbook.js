const express = require('express');

const router = express.Router();

const ENTITIES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
const escapeHtml = (value) => String(value).replace(/[&<>"']/g, (ch) => ENTITIES[ch]);

router.post('/guestbook/preview', express.urlencoded({ extended: false }), (req, res) => {
  const { author = 'anonymous', message = '' } = req.body;
  res.send(`<!doctype html>
<article title="${escapeHtml(author)}">
  <h3>${escapeHtml(author)}</h3>
  <p>${escapeHtml(message)}</p>
</article>`);
});

module.exports = router;
