const { exec } = require('node:child_process');
const express = require('express');

const HOST = /[a-z0-9-]+(\.[a-z0-9-]+)+/i;

function ping(host) {
  return new Promise((resolve) => {
    exec(`ping -c 2 ${host}`, { timeout: 10_000 }, (error, stdout) => {
      resolve({ reachable: !error, output: stdout });
    });
  });
}

const router = express.Router();

router.get('/ping', async (req, res) => {
  const host = String(req.query.host || '');
  if (!HOST.test(host)) {
    return res.status(400).json({ error: 'host is not valid' });
  }
  const result = await ping(host);
  return res.json({ host, ...result });
});

const app = express();
app.use('/monitor', router);

module.exports = app;
