// Prova dell'indirizzo a cui una societa' sportiva vuole ricevere i risultati delle gare.
import { lookup } from 'node:dns';
import https from 'node:https';
import { BlockList, isIP, type LookupFunction } from 'node:net';
import { Router, type Request, type Response } from 'express';

const RETI_RISERVATE: ReadonlyArray<[string, number]> = [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
  ['168.63.129.16', 32], ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24],
  ['192.168.0.0', 16], ['198.18.0.0', 15], ['224.0.0.0', 4], ['240.0.0.0', 4],
];

const riservate = new BlockList();
for (const [rete, bit] of RETI_RISERVATE) riservate.addSubnet(rete, bit, 'ipv4');

// Si collega solo agli indirizzi controllati qui, che sono gli stessi usati dalla connessione.
const risolvi: LookupFunction = (host, opzioni, fine) => {
  lookup(host, { family: 4, all: true }, (errore, indirizzi) => {
    if (errore) return fine(errore, '', 4);
    if (indirizzi.length === 0 || indirizzi.some((i) => riservate.check(i.address, 'ipv4'))) {
      return fine(new Error('indirizzo riservato'), '', 4);
    }
    if (opzioni.all) return fine(null, indirizzi);
    return fine(null, indirizzi[0]!.address, 4);
  });
};

function leggiIndirizzo(testo: unknown): URL | null {
  if (typeof testo !== 'string' || !URL.canParse(testo)) return null;
  const url = new URL(testo);
  const host = url.hostname.replace(/^\[|\]$/g, '');
  if (url.protocol !== 'https:' || url.port !== '' || url.username || url.password) return null;
  return isIP(host) === 0 ? url : null;
}

function invia(url: URL, corpo: object): Promise<number> {
  return new Promise((resolve, reject) => {
    const opzioni = { method: 'POST', lookup: risolvi, agent: false, signal: AbortSignal.timeout(5000) } as const;
    const richiesta = https.request(url, opzioni, (risposta) => {
      risposta.resume();
      resolve(risposta.statusCode ?? 0);
    });
    richiesta.setHeader('Content-Type', 'application/json');
    richiesta.on('error', reject);
    richiesta.end(JSON.stringify(corpo));
  });
}

export const router = Router();

router.post('/notifiche/prova', async (req: Request, res: Response) => {
  const url = leggiIndirizzo((req.body as { url?: unknown } | undefined)?.url);
  if (!url) {
    return void res.status(400).json({ errore: 'Serve un indirizzo https con il nome del sito' });
  }
  const stato = await invia(url, { evento: 'prova', gara: null }).catch(() => 0);
  res.json({ consegnata: stato >= 200 && stato < 300 });
});
