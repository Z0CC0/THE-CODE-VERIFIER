const express = require('express');
const Joi = require('joi');
const fs = require('node:fs/promises');
const path = require('node:path');

const router = express.Router();

const schema = Joi.object({
  slug: Joi.string().pattern(/^[a-z0-9-]+$/).max(60).required(),
  lang: Joi.string().valid('en', 'it').default('en'),
});

router.get('/help/:slug', async (req, res) => {
  const { error, value } = schema.validate({ slug: req.params.slug, lang: req.query.lang });
  if (error) {
    return res.status(400).json({ error: error.details[0].message });
  }
  const file = path.join(__dirname, 'content', value.lang, `${value.slug}.md`);
  try {
    const markdown = await fs.readFile(file, 'utf8');
    res.json({ markdown });
  } catch {
    res.status(404).json({ error: 'page not found' });
  }
});

module.exports = router;
