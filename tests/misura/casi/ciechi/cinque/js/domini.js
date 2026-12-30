const express = require('express');
const { exec } = require('node:child_process');

const router = express.Router();

const CAMPI = {
  'registrar': 'registrar',
  'creation date': 'creato',
  'registry expiry date': 'scade',
};

function leggiScheda(testo) {
  const scheda = {};
  for (const riga of testo.split('\n')) {
    const taglio = riga.indexOf(':');
    if (taglio < 0) continue;
    const campo = CAMPI[riga.slice(0, taglio).trim().toLowerCase()];
    if (campo && !scheda[campo]) scheda[campo] = riga.slice(taglio + 1).trim();
  }
  return scheda;
}

function interroga(dominio) {
  return new Promise((resolve, reject) => {
    exec(`whois ${dominio}`, { timeout: 8000 }, (errore, uscita) => {
      if (errore) return reject(errore);
      resolve(uscita);
    });
  });
}

router.get('/domini/scheda', async (req, res) => {
  const dominio = req.query.dominio;
  try {
    const testo = await interroga(dominio);
    res.json({ dominio, ...leggiScheda(testo) });
  } catch (errore) {
    res.status(502).json({ errore: 'servizio whois non disponibile' });
  }
});

module.exports = router;
