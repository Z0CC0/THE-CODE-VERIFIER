const express = require('express');

const router = express.Router();

router.post('/settings/restore', express.text({ type: '*/*', limit: '64kb' }), (req, res) => {
  let settings;
  try {
    settings = JSON.parse(Buffer.from(req.body, 'base64').toString('utf8'));
  } catch {
    return res.status(400).json({ error: 'corrupted backup' });
  }
  if (typeof settings !== 'object' || settings === null || Array.isArray(settings)) {
    return res.status(400).json({ error: 'unexpected format' });
  }
  const { theme = 'light', locale = 'en' } = settings;
  res.json({ theme, locale });
});

module.exports = router;
