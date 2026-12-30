// Prova di lettura dei testi dell'audioguida: riceve il testo e restituisce il WAV.
import http from 'node:http';
import { spawn } from 'node:child_process';

const VOCI = new Map([
  ['it', ['-v', 'it', '-s', '145']],
  ['en', ['-v', 'en-gb', '-s', '155']],
  ['fr', ['-v', 'fr-fr', '-s', '150']],
]);
const TESTO_MASSIMO = 4000;

async function leggiTesto(req) {
  const pezzi = [];
  let totale = 0;
  for await (const pezzo of req) {
    totale += pezzo.length;
    if (totale > TESTO_MASSIMO) return null;
    pezzi.push(pezzo);
  }
  return Buffer.concat(pezzi).toString('utf8');
}

function sintetizza(testo, opzioni) {
  return new Promise((resolve, reject) => {
    const voce = spawn('espeak-ng', [...opzioni, '--stdin', '--stdout'], {
      stdio: ['pipe', 'pipe', 'ignore'],
      timeout: 20_000,
    });
    const audio = [];
    voce.stdout.on('data', (pezzo) => audio.push(pezzo));
    voce.on('error', reject);
    voce.on('close', (codice) =>
      codice === 0 ? resolve(Buffer.concat(audio)) : reject(new Error('sintesi interrotta')),
    );
    voce.stdin.on('error', () => {});
    voce.stdin.end(testo);
  });
}

const server = http.createServer(async (req, res) => {
  const [percorso, ricerca] = req.url.split('?');
  const opzioni = VOCI.get(new URLSearchParams(ricerca).get('lingua') ?? 'it');
  if (req.method !== 'POST' || percorso !== '/prova-voce' || !opzioni) {
    return res.writeHead(404).end();
  }
  try {
    const testo = await leggiTesto(req);
    if (!testo) return res.writeHead(400).end();
    const audio = await sintetizza(testo, opzioni);
    res.writeHead(200, { 'Content-Type': 'audio/wav', 'Content-Length': audio.length });
    res.end(audio);
  } catch {
    res.writeHead(502).end();
  }
});

server.listen(3103, '127.0.0.1');
