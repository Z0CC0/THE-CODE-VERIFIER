const express = require('express');
const fs = require('fs');
const path = require('path');

const router = express.Router();
const RADICE = path.resolve('dati/ricevute');

router.get('/ricevute', (req, res) => {
  const richiesta = req.query.doc;
  if (typeof richiesta !== 'string') return res.sendStatus(400);

  const completo = path.resolve(RADICE, richiesta);
  if (!completo.startsWith(RADICE)) {
    return res.status(403).send('Accesso negato');
  }
  fs.createReadStream(completo)
    .on('error', () => res.sendStatus(404))
    .pipe(res);
});

module.exports = router;
