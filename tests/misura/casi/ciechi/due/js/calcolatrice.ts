import { Hono } from 'hono';

export const calcolatrice = new Hono();

function applica(op: string, a: number, b: number): number | undefined {
  switch (op) {
    case 'somma':
      return a + b;
    case 'differenza':
      return a - b;
    case 'prodotto':
      return a * b;
    case 'quoziente':
      return b === 0 ? undefined : a / b;
    default:
      return undefined;
  }
}

calcolatrice.post('/calcola', async (c) => {
  const corpo = await c.req.json<{ op: string; a: unknown; b: unknown }>();
  const risultato = applica(corpo.op, Number(corpo.a), Number(corpo.b));
  if (risultato === undefined || !Number.isFinite(risultato)) {
    return c.json({ errore: 'operazione non valida' }, 400);
  }
  return c.json({ risultato });
});
