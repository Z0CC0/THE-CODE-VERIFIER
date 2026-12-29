const express = require('express');
const { execFile } = require('node:child_process');

const router = express.Router();
const HOSTNAME = /^[a-zA-Z0-9](?:[a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?$/;

router.post('/trace', express.json(), (req, res) => {
  const host = req.body.host;
  if (typeof host !== 'string' || !HOSTNAME.test(host)) {
    return res.status(400).json({ error: 'invalid host' });
  }
  execFile('traceroute', ['-m', '15', host], { timeout: 30000 }, (error, stdout) => {
    if (error) {
      return res.status(502).json({ error: 'trace failed' });
    }
    res.type('text/plain').send(stdout);
  });
});

module.exports = router;
