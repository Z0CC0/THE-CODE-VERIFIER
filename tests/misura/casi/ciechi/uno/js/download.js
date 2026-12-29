const express = require('express');
const path = require('path');

const app = express();
const FILES_DIR = path.join(__dirname, 'public-files');

app.get('/download', (req, res) => {
  const name = path.basename(String(req.query.file || ''));
  if (!name || name.startsWith('.')) {
    return res.status(400).send('Invalid file');
  }
  res.download(path.join(FILES_DIR, name), (err) => {
    if (err && !res.headersSent) res.status(404).send('Not found');
  });
});

app.listen(3000);
