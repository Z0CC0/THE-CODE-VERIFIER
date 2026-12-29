const fs = require('node:fs/promises');
const path = require('node:path');
const express = require('express');

const ROOT = path.resolve('/srv/handbook/pages');

function resolvePage(name) {
  const target = path.resolve(ROOT, name);
  const relative = path.relative(ROOT, target);
  if (!relative || relative.startsWith('..') || path.isAbsolute(relative)) {
    return null;
  }
  return target;
}

const app = express();

app.get('/handbook', async (req, res) => {
  const page = resolvePage(String(req.query.page || 'index.md'));
  if (!page) {
    return res.status(400).json({ error: 'page name not valid' });
  }
  try {
    const text = await fs.readFile(page, 'utf8');
    return res.type('text/plain').send(text);
  } catch {
    return res.status(404).json({ error: 'page not found' });
  }
});

module.exports = app;
