import { Hono } from 'hono';

const STAZIONI = new Map<string, string>([
  ['roma', 'https://meteo.example.com/stazioni/101'],
  ['milano', 'https://meteo.example.com/stazioni/205'],
  ['napoli', 'https://meteo.example.com/stazioni/317'],
]);

export const meteo = new Hono();

meteo.get('/meteo/:citta', async (c) => {
  const indirizzo = STAZIONI.get(c.req.param('citta').toLowerCase());
  if (indirizzo === undefined) {
    return c.json({ errore: 'città non coperta' }, 404);
  }
  const risposta = await fetch(indirizzo);
  if (!risposta.ok) {
    return c.json({ errore: 'servizio non disponibile' }, 502);
  }
  return c.json(await risposta.json());
});
