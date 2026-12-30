const express = require('express');

const app = express();
app.use(express.urlencoded({ extended: false }));

const SITO = 'https://ritiri.example.com';
const FASCE = ['mattina', 'pomeriggio', 'sera'];

const pacchi = new Map([
  ['RT00418822', { stato: 'in sede', fascia: null }],
  ['RT00418907', { stato: 'in sede', fascia: null }],
]);

/** Indirizzo completo a cui tornare, sempre dentro il nostro sito. */
function ritorno(valore) {
  if (typeof valore !== 'string') return `${SITO}/`;
  let url;
  try {
    url = new URL(valore, SITO);
  } catch {
    return `${SITO}/`;
  }
  return url.protocol === 'https:' && url.origin === SITO ? url.href : `${SITO}/`;
}

app.post('/ritiri/:codice', (req, res) => {
  const pacco = pacchi.get(req.params.codice);
  const { fascia, torna } = req.body;
  if (!pacco || !FASCE.includes(fascia)) {
    return res.status(400).json({ errore: 'Prenotazione non valida' });
  }
  pacco.fascia = fascia;
  res.redirect(303, ritorno(torna));
});

app.listen(3107, '127.0.0.1');
