const path = require('node:path');
const express = require('express');

const router = express.Router();

const CARTELLA = path.resolve(process.env.SCHEDE_DIR || '/srv/magazzino/schede');

const prodotti = new Map([
  ['TR-200', { nome: 'Trapano a colonna', scheda: 'utensili/tr-200.pdf' }],
  ['LV-15', { nome: 'Levigatrice orbitale', scheda: 'utensili/lv-15.pdf' }],
]);

router.get('/prodotti/:codice', (req, res) => {
  const prodotto = prodotti.get(req.params.codice);
  if (!prodotto) return res.status(404).json({ errore: 'Prodotto sconosciuto' });
  res.json({ ...prodotto, scarica: `/schede?file=${encodeURIComponent(prodotto.scheda)}` });
});

router.get('/schede', (req, res, next) => {
  const { file } = req.query;
  if (typeof file !== 'string' || path.extname(file) !== '.pdf') {
    return res.status(400).json({ errore: 'Scheda non valida' });
  }
  const opzioni = {
    root: CARTELLA,
    dotfiles: 'deny',
    headers: { 'Content-Disposition': 'attachment', 'X-Content-Type-Options': 'nosniff' },
  };
  res.sendFile(file, opzioni, (err) => {
    if (!err) return;
    if (res.headersSent) return next(err);
    res.status(404).json({ errore: 'Scheda non trovata' });
  });
});

module.exports = router;
