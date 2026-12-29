const express = require('express');
const { exec } = require('child_process');

const app = express();

app.get('/logs/search', (req, res) => {
  const term = String(req.query.q || '').slice(0, 100);
  if (!term) {
    return res.status(400).json({ error: 'missing query' });
  }
  const command = `grep -n -F -- ${JSON.stringify(term)} /var/log/app/current.log | tail -n 50`;
  exec(command, (err, stdout) => {
    if (err && err.code !== 1) return res.status(500).json({ error: 'search failed' });
    res.json({ lines: stdout.split('\n').filter(Boolean) });
  });
});

app.listen(3000);
