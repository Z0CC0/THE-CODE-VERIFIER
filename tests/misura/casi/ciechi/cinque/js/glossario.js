'use strict';

const express = require('express');

const app = express();

const VOCI = [
  { termine: 'Ammortamento', testo: 'Ripartizione di un costo su piu\' esercizi.' },
  { termine: 'Cash flow', testo: 'Flusso di cassa (entrate meno uscite) in un periodo.' },
  { termine: 'EBITDA', testo: 'Margine operativo lordo, prima di interessi e imposte.' },
];

const SPECIALI = /[.*+?^${}()|[\]\\]/g;

const letterale = (testo) => testo.replace(SPECIALI, '\\$&');

function costruisciFiltro({ q, inizio }) {
  if (typeof q !== 'string') return null;
  const testo = q.trim().slice(0, 60);
  if (!testo) return null;
  const ancora = inizio === '1' ? '^' : '';
  return new RegExp(`${ancora}${letterale(testo)}`, 'gi');
}

function contaPresenze(filtro, testo) {
  return [...testo.matchAll(filtro)].length;
}

app.get('/glossario', (req, res) => {
  const filtro = costruisciFiltro(req.query);
  if (!filtro) {
    return res.json({ voci: VOCI });
  }
  const voci = VOCI
    .map((voce) => ({
      ...voce,
      presenze: contaPresenze(filtro, voce.termine) * 10 + contaPresenze(filtro, voce.testo),
    }))
    .filter((voce) => voce.presenze > 0)
    .sort((a, b) => b.presenze - a.presenze);
  return res.json({ voci });
});

app.listen(3003, '127.0.0.1');
