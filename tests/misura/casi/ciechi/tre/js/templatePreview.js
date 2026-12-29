const express = require('express');
const nunjucks = require('nunjucks');

const env = new nunjucks.Environment(null, { autoescape: true });

const TEMPLATES = new Map([
  ['welcome', '<h1>Welcome {{ customer }}</h1><p>Your account is ready.</p>'],
  ['reminder', '<h1>Hello {{ customer }}</h1><p>Invoice {{ reference }} is still open.</p>'],
  ['thanks', '<h1>Thank you {{ customer }}</h1><p>Order {{ reference }} is on its way.</p>'],
]);

function renderMessage(kind, details) {
  const template = TEMPLATES.get(kind);
  if (template === undefined) {
    return null;
  }
  return env.renderString(template, {
    customer: String(details.customer ?? 'customer'),
    reference: String(details.reference ?? '-'),
  });
}

const app = express();
app.use(express.urlencoded({ extended: false }));

app.post('/messages/:kind/preview', (req, res) => {
  const html = renderMessage(req.params.kind, req.body ?? {});
  if (html === null) {
    return res.status(404).json({ error: 'message not found' });
  }
  return res.type('html').send(html);
});

module.exports = app;
