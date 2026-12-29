import Fastify from 'fastify';
import mysql from 'mysql2/promise';
import { z } from 'zod';

const Parametri = z.object({
  giorni: z.coerce.number().int().min(1).max(365).default(30),
});

export const app = Fastify();
const db = mysql.createPool({ uri: process.env.DATABASE_URL as string });

app.get('/statistiche/visite', async (richiesta, risposta) => {
  const esito = Parametri.safeParse(richiesta.query);
  if (!esito.success) {
    return risposta.code(400).send({ errore: 'parametri non validi' });
  }
  const { giorni } = esito.data;
  const [righe] = await db.query(
    `SELECT DATE(quando) AS giorno, COUNT(*) AS visite
       FROM visite
      WHERE quando > NOW() - INTERVAL ${giorni} DAY
      GROUP BY giorno`
  );
  return { righe };
});
