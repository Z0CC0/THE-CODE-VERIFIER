'use strict';

const ejs = require('ejs');
const express = require('express');

const app = express();
app.use(express.json({ limit: '100kb' }));

const LAYOUT = {
  header: '<p>Dear <%= contact.firstName %>,</p>',
  footer: '<p>Best regards,<br><%= sender %></p>',
};

const SAMPLE_CONTACT = { firstName: 'Reader', city: 'Turin' };

// Marketing writes plain HTML: template tags are reserved for the layout
function stripTags(html) {
  return html.replace(/<%|%>/g, '');
}

function buildTemplate(body) {
  const paragraphs = body
    .split(/\n{2,}/)
    .map((paragraph) => `<div class="block">${stripTags(paragraph)}</div>`);
  return [LAYOUT.header, ...paragraphs, LAYOUT.footer].join('\n');
}

function renderMail({ body, sender }, contact) {
  return ejs.render(buildTemplate(body), { contact, sender });
}

app.post('/campaigns/preview', (req, res) => {
  const { body, sender = 'The team' } = req.body;
  if (typeof body !== 'string' || body.length > 20000) {
    return res.status(400).json({ message: 'Body is required' });
  }
  try {
    return res.json({ html: renderMail({ body, sender }, SAMPLE_CONTACT) });
  } catch (error) {
    return res.status(422).json({ message: 'The mail could not be rendered' });
  }
});

app.listen(3006, '127.0.0.1');
