import express, { Request, Response } from 'express';
import { Pool } from 'pg';
import { z } from 'zod';

const app = express();
const db = new Pool();

const Filtro = z.object({
  ordina: z.enum(['nome', 'prezzo']).default('nome'),
  pagina: z.coerce.number().int().min(0).default(0),
});

app.get('/prodotti', async (req: Request, res: Response) => {
  const esito = Filtro.safeParse(req.query);
  if (!esito.success) {
    res.status(400).json(esito.error.issues);
    return;
  }
  const { ordina, pagina } = esito.data;
  const { rows } = await db.query(`SELECT * FROM prodotti ORDER BY ${ordina} LIMIT 20 OFFSET ${pagina * 20}`);
  res.json(rows);
});
