const express = require('express');
const path = require('node:path');
const fs = require('node:fs');

const router = express.Router();
const UPLOADS = path.join(__dirname, '..', 'uploads');

router.get('/attachments', (req, res) => {
  const target = path.join(UPLOADS, String(req.query.name || ''));
  if (!fs.existsSync(target)) {
    return res.status(404).send('Not found');
  }
  res.type('application/octet-stream');
  fs.createReadStream(target).pipe(res);
});

module.exports = router;
