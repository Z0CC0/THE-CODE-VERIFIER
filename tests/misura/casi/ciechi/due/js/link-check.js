const express = require('express');
const { query, validationResult } = require('express-validator');

const router = express.Router();

router.get(
  '/links/check',
  query('url').isURL({ protocols: ['https'], host_whitelist: ['www.example.com'] }),
  async (req, res) => {
    const problems = validationResult(req);
    try {
      const response = await fetch(req.query.url, { method: 'GET' });
      const body = await response.text();
      res.json({
        status: response.status,
        length: body.length,
        title: /<title>(.*?)<\/title>/i.exec(body)?.[1] ?? null,
        warnings: problems.array().length,
      });
    } catch {
      res.status(502).json({ error: 'unreachable' });
    }
  }
);

module.exports = router;
