const express = require('express');
const { exec } = require('node:child_process');

const router = express.Router();

router.post('/export/pdf', express.json(), (req, res) => {
  const { documentId, title } = req.body;
  const id = Number.parseInt(documentId, 10);
  if (Number.isNaN(id)) {
    return res.status(400).json({ error: 'documentId required' });
  }

  const command = `wkhtmltopdf --title "${title}" /tmp/doc-${id}.html /tmp/doc-${id}.pdf`;
  exec(command, (error) => {
    if (error) {
      return res.status(500).json({ error: 'conversion failed' });
    }
    res.download(`/tmp/doc-${id}.pdf`);
  });
});

module.exports = router;
