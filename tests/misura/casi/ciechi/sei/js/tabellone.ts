import express, { type Request, type Response } from 'express';
import Handlebars from 'handlebars';

interface RichiestaTabellone {
  titolo?: unknown;
  blocchi?: unknown;
  avviso?: unknown;
}

interface Partenza {
  ora: string;
  meta: string;
  banchina: number;
}

// Ogni stazione compone il proprio tabellone scegliendo i blocchi e il loro ordine.
const BLOCCHI = new Map<string, string>([
  ['titolo', '<h1>{{titolo}}</h1>'],
  ['avviso', '{{#if avviso}}<p class="avviso">{{avviso}}</p>{{/if}}'],
  ['partenze', '<ul>{{#each partenze}}<li>{{ora}} {{meta}} <b>{{banchina}}</b></li>{{/each}}</ul>'],
  ['orologio', '<time data-aggiorna="1"></time>'],
]);

const partenze: Partenza[] = [
  { ora: '09:10', meta: 'Porto', banchina: 3 },
  { ora: '09:25', meta: 'Ospedale', banchina: 1 },
];

function componiModello(scelti: unknown): Handlebars.TemplateDelegate {
  const nomi = Array.isArray(scelti) ? scelti.slice(0, 8) : ['titolo', 'partenze'];
  const pezzi = nomi
    .map((nome) => BLOCCHI.get(nome as string))
    .filter((pezzo): pezzo is string => pezzo !== undefined);
  return Handlebars.compile(`<!doctype html><meta charset="utf-8"><main>${pezzi.join('\n')}</main>`);
}

const testo = (valore: unknown, massimo: number): string =>
  typeof valore === 'string' ? valore.slice(0, massimo) : '';

const app = express();
app.use(express.json({ limit: '10kb' }));

app.post('/tabellone', (req: Request<object, string, RichiestaTabellone>, res: Response<string>) => {
  const { titolo, blocchi, avviso } = req.body;
  const modello = componiModello(blocchi);
  res.type('html').send(
    modello({ titolo: testo(titolo, 80) || 'Partenze', avviso: testo(avviso, 300), partenze }),
  );
});

app.listen(3120, '127.0.0.1');
