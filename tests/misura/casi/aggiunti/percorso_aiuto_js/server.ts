import express from 'express';
import { readFile } from 'node:fs/promises';
import { percorsoSicuro } from './percorsi';

const app = express();

app.get('/note/:nome', async (req, res) => {
  const percorso = percorsoSicuro('note', req.params.nome);
  if (percorso === null) {
    res.sendStatus(404);
    return;
  }
  res.type('text/plain').send(await readFile(percorso, 'utf8'));
});
