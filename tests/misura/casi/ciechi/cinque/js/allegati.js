'use strict';

const fs = require('node:fs');
const path = require('node:path');
const express = require('express');

const app = express();
const CARTELLA = '/srv/ticket/allegati';

const TIPI = { '.pdf': 'application/pdf', '.png': 'image/png', '.txt': 'text/plain' };

function percorsoAllegato(nome) {
  if (typeof nome !== 'string' || nome === '') return null;
  if (nome.includes('..') || path.isAbsolute(nome) || nome.includes('\\')) return null;
  // il client codifica i nomi con spazi e accenti prima di metterli nel link
  return path.join(CARTELLA, decodeURIComponent(nome));
}

app.get('/allegati', (req, res) => {
  let percorso;
  try {
    percorso = percorsoAllegato(req.query.nome);
  } catch {
    percorso = null;
  }
  if (!percorso) {
    return res.status(400).json({ errore: 'nome non valido' });
  }

  const flusso = fs.createReadStream(percorso);
  flusso.on('open', () => {
    const tipo = TIPI[path.extname(percorso).toLowerCase()] || 'application/octet-stream';
    res.set('Content-Type', tipo);
    res.set('Content-Disposition', 'attachment');
    flusso.pipe(res);
  });
  flusso.on('error', () => {
    if (!res.headersSent) res.status(404).json({ errore: 'allegato inesistente' });
    else res.destroy();
  });
});

app.listen(3002, '127.0.0.1');
