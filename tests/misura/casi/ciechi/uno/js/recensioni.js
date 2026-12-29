const express = require('express');

const app = express();
app.use(express.urlencoded({ extended: false }));

const ENTITIES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };

function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, (c) => ENTITIES[c]);
}

app.post('/reviews/preview', (req, res) => {
  const title = escapeHtml(req.body.title);
  const text = escapeHtml(req.body.text);
  res.send(`<section class="review">
  <h3>${title}</h3>
  <p title="${title}">${text}</p>
</section>`);
});

app.listen(3000);
