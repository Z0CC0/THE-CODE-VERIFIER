'use strict';

const express = require('express');
const { creaSessione, verificaCredenziali } = require('./utenti');

const SITO = 'https://negozio.example.com';

const router = express.Router();
router.use(express.urlencoded({ extended: false }));

/** Pagina a cui tornare dopo l'accesso: solo pagine del negozio, senza l'host. */
function paginaDiRitorno(valore) {
  if (typeof valore !== 'string') return '/';
  try {
    const indirizzo = new URL(valore, SITO);
    if (indirizzo.origin !== SITO) return '/';
    return indirizzo.pathname + indirizzo.search;
  } catch {
    return '/';
  }
}

router.post('/accedi', async (req, res, next) => {
  try {
    const { email, password } = req.body;
    const utente = await verificaCredenziali(email, password);
    if (!utente) {
      return res.status(401).json({ errore: 'credenziali non valide' });
    }
    await creaSessione(req, res, utente);
    return res.redirect(303, paginaDiRitorno(req.query.torna));
  } catch (errore) {
    return next(errore);
  }
});

module.exports = router;
