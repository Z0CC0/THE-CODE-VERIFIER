import { Hono } from 'hono';

type Grandezza = 't' | 'u' | 'v';
type Calcolo = (...valori: number[]) => number;

interface Indice {
  readonly argomenti: readonly Grandezza[];
  readonly corpo: string;
}

// Le formule arrivano dal manuale della rete di stazioni, copiate cosi' come sono.
const INDICI: Record<string, Indice> = {
  rugiada: {
    argomenti: ['t', 'u'],
    corpo: 'const g = Math.log(u / 100) + (17.62 * t) / (243.12 + t); return (243.12 * g) / (17.62 - g);',
  },
  vento: {
    argomenti: ['t', 'v'],
    corpo: 'const k = Math.pow(v, 0.16); return 13.12 + 0.6215 * t - 11.37 * k + 0.3965 * t * k;',
  },
  disagio: {
    argomenti: ['t', 'u'],
    corpo: 'return t - 0.55 * (1 - 0.01 * u) * (t - 14.5);',
  },
};

const compilati = new Map<string, Calcolo>();

function calcoloPer(nome: string): Calcolo | undefined {
  if (!Object.hasOwn(INDICI, nome)) return undefined;
  let calcolo = compilati.get(nome);
  if (!calcolo) {
    const { argomenti, corpo } = INDICI[nome]!;
    calcolo = new Function(...argomenti, corpo) as Calcolo;
    compilati.set(nome, calcolo);
  }
  return calcolo;
}

const app = new Hono();

app.get('/indici/:nome', (c) => {
  const nome = c.req.param('nome');
  const calcolo = calcoloPer(nome);
  if (!calcolo) return c.json({ errore: 'Indice sconosciuto' }, 404);

  const valori = INDICI[nome]!.argomenti.map((g) => Number(c.req.query(g) ?? Number.NaN));
  const risultato = calcolo(...valori);
  if (!Number.isFinite(risultato)) return c.json({ errore: 'Valori mancanti o non validi' }, 400);
  return c.json({ indice: nome, valore: Math.round(risultato * 10) / 10 });
});

export default app;
