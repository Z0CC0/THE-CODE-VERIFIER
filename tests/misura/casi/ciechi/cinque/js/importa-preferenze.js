'use strict';

const express = require('express');
const serialize = require('node-serialize');

const app = express();
app.use(express.json({ limit: '50kb' }));

const MARCATORE_FUNZIONE = '_$$ND_FUNC$$_';
const PREDEFINITE = { tema: 'chiaro', lingua: 'it', righe: 25 };

function decodifica(codice) {
  const testo = Buffer.from(String(codice), 'base64').toString('utf8');
  // le preferenze contengono solo valori, mai funzioni
  if (testo.includes(MARCATORE_FUNZIONE)) {
    throw new Error('contenuto non ammesso');
  }
  return serialize.unserialize(testo);
}

function unisci(ricevute) {
  const risultato = { ...PREDEFINITE };
  for (const chiave of Object.keys(PREDEFINITE)) {
    if (typeof ricevute[chiave] === typeof PREDEFINITE[chiave]) {
      risultato[chiave] = ricevute[chiave];
    }
  }
  return risultato;
}

app.get('/preferenze/esporta', (req, res) => {
  const testo = serialize.serialize(PREDEFINITE);
  res.json({ codice: Buffer.from(testo).toString('base64') });
});

app.post('/preferenze/importa', (req, res) => {
  try {
    res.json({ preferenze: unisci(decodifica(req.body.codice)) });
  } catch (errore) {
    res.status(400).json({ errore: 'codice delle preferenze non valido' });
  }
});

app.listen(3001, '127.0.0.1');
