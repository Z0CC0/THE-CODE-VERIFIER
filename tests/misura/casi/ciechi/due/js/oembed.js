const express = require('express');

const router = express.Router();
const ALLOWED_ORIGINS = ['https://video.example.com', 'https://audio.example.com'];

router.get('/oembed', async (req, res) => {
  let target;
  try {
    target = new URL(String(req.query.url));
  } catch {
    return res.status(400).json({ error: 'invalid url' });
  }
  if (!ALLOWED_ORIGINS.includes(target.origin)) {
    return res.status(403).json({ error: 'provider not supported' });
  }

  try {
    const upstream = await fetch(target, { redirect: 'error', signal: AbortSignal.timeout(5000) });
    res.json(await upstream.json());
  } catch {
    res.status(502).json({ error: 'provider unreachable' });
  }
});

module.exports = router;
