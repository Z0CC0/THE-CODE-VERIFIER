const express = require('express');
const axios = require('axios');

const router = express.Router();

router.get('/proxy/image', async (req, res) => {
  let parsed;
  try {
    parsed = new URL(String(req.query.src));
  } catch {
    return res.sendStatus(400);
  }
  if (!parsed.hostname.includes('cdn.example.com')) {
    return res.sendStatus(403);
  }
  const image = await axios.get(parsed.href, { responseType: 'arraybuffer' });
  res.set('content-type', 'image/jpeg');
  res.send(Buffer.from(image.data));
});

module.exports = router;
