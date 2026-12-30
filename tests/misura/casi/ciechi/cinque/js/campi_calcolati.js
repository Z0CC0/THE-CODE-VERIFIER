'use strict';

// Campi calcolati dei fogli: ogni colonna puo' avere una formula scritta dall'utente.
const vm = require('node:vm');
const express = require('express');

const app = express();
app.use(express.json({ limit: '200kb' }));

const TEMPO_MASSIMO = 50;
const RIGHE_MASSIME = 500;

function creaAmbiente(riga) {
  // nella formula si vedono solo i valori della riga e Math
  return vm.createContext({ riga: { ...riga }, Math }, {
    codeGeneration: { strings: false, wasm: false },
  });
}

function valuta(formula, riga) {
  const programma = new vm.Script(`(${formula})`, { filename: 'formula.js' });
  return programma.runInContext(creaAmbiente(riga), { timeout: TEMPO_MASSIMO });
}

app.post('/fogli/calcola', (req, res) => {
  const { formula, righe } = req.body;
  if (typeof formula !== 'string' || !Array.isArray(righe)) {
    return res.status(400).json({ errore: 'servono formula e righe' });
  }
  if (righe.length > RIGHE_MASSIME) {
    return res.status(413).json({ errore: 'troppe righe' });
  }
  try {
    const valori = righe.map((riga) => valuta(formula, riga));
    return res.json({ valori });
  } catch (errore) {
    return res.status(422).json({ errore: errore.message });
  }
});

app.listen(3000, '127.0.0.1');
