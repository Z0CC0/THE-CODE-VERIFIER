const express = require('express');
const path = require('node:path');

const router = express.Router();
const BASE = path.resolve('/srv/portal/documents');

router.get('/documents', (req, res) => {
  const requested = req.query.file;
  if (typeof requested !== 'string' || requested.includes('\0')) {
    return res.status(400).json({ error: 'file is required' });
  }
  const full = path.resolve(BASE, requested);
  if (!full.startsWith(BASE + path.sep)) {
    return res.status(403).json({ error: 'forbidden' });
  }
  res.download(full);
});

module.exports = router;
