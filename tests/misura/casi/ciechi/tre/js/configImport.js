const express = require('express');
const yaml = require('js-yaml');

const app = express();
app.use(express.text({ type: ['application/yaml', 'text/yaml'], limit: '50kb' }));

function shortText(value, fallback) {
  return typeof value === 'string' ? value.slice(0, 80) : fallback;
}

function readPipeline(source) {
  const document = yaml.load(source, { schema: yaml.JSON_SCHEMA });
  if (!document || !Array.isArray(document.steps)) {
    throw new TypeError('steps are missing');
  }
  return {
    name: shortText(document.name, 'pipeline'),
    steps: document.steps.slice(0, 50).map((step, index) => ({
      position: index + 1,
      title: shortText(step?.title, ''),
    })),
  };
}

app.post('/pipelines/import', (req, res) => {
  if (typeof req.body !== 'string') {
    return res.status(415).json({ error: 'a YAML document is required' });
  }
  try {
    return res.status(201).json(readPipeline(req.body));
  } catch {
    return res.status(400).json({ error: 'the document is not valid' });
  }
});

module.exports = app;
