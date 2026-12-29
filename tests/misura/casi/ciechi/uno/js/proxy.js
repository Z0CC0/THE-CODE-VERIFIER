const express = require('express');

const app = express();
const BLOCKED = ['localhost', '127.0.0.1', '0.0.0.0'];

app.get('/fetch', async (req, res) => {
  let target;
  try {
    target = new URL(String(req.query.url));
  } catch {
    return res.status(400).json({ error: 'invalid url' });
  }
  if (BLOCKED.includes(target.hostname)) {
    return res.status(403).json({ error: 'blocked host' });
  }
  const upstream = await fetch(target);
  const body = await upstream.text();
  res.status(upstream.status).type('text/plain').send(body);
});

app.listen(3000);
