import express, { Request, Response } from 'express';
import { Pool } from 'pg';
import { z } from 'zod';

const app = express();
const db = new Pool();

const Filtro = z.object({
  ordina: z.string().min(1).max(40),
});

app.get('/prodotti', async (req: Request, res: Response) => {
  const { ordina } = Filtro.parse(req.query);
  const { rows } = await db.query(`SELECT * FROM prodotti ORDER BY ${ordina} LIMIT 20`);
  res.json(rows);
});
