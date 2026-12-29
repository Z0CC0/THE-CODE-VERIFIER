const express = require('express');
const { Pool } = require('pg');
const { z } = require('zod');

const app = express();
const pool = new Pool();

const parametri = z.object({
  sala: z.coerce.number().int().positive(),
});

app.get('/prenotazioni', async (req, res) => {
  const esito = parametri.safeParse(req.query);
  if (!esito.success) {
    return res.status(400).json({ errore: 'parametro sala non valido' });
  }
  const { sala } = esito.data;
  const { rows } = await pool.query(
    `SELECT id, inizio, fine FROM prenotazioni WHERE sala_id = ${sala} ORDER BY inizio`
  );
  res.json(rows);
});

app.listen(3000);
