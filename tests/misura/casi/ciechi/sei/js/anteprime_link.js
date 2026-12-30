// Titolo delle pagine linkate nella bacheca del museo.
const dns = require('node:dns');
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const express = require('express');

const interni = new net.BlockList();
interni.addSubnet('0.0.0.0', 8, 'ipv4');
interni.addSubnet('10.0.0.0', 8, 'ipv4');
interni.addSubnet('100.64.0.0', 10, 'ipv4');
interni.addSubnet('127.0.0.0', 8, 'ipv4');
interni.addSubnet('169.254.0.0', 16, 'ipv4');
interni.addSubnet('172.16.0.0', 12, 'ipv4');
interni.addSubnet('192.168.0.0', 16, 'ipv4');

// Il controllo sta nella risoluzione del nome, cosi' vale per l'indirizzo usato davvero.
function risolviPubblico(host, opzioni, fine) {
  dns.lookup(host, { family: 4, all: true }, (err, indirizzi) => {
    if (err) return fine(err);
    if (indirizzi.some(({ address }) => interni.check(address, 'ipv4'))) {
      return fine(new Error(`${host} e' un indirizzo interno`));
    }
    if (opzioni.all) return fine(null, indirizzi);
    return fine(null, indirizzi[0].address, 4);
  });
}

function scarica(indirizzo) {
  const url = new URL(indirizzo);
  const modulo = url.protocol === 'https:' ? https : http;
  return new Promise((resolve, reject) => {
    const richiesta = modulo.get(url, { lookup: risolviPubblico, timeout: 4000 }, (risposta) => {
      let testo = '';
      risposta.setEncoding('utf8');
      risposta.on('data', (pezzo) => {
        testo += pezzo;
        if (testo.length > 200_000) risposta.destroy();
      });
      risposta.on('close', () => resolve(testo));
    });
    richiesta.on('timeout', () => richiesta.destroy(new Error('tempo scaduto')));
    richiesta.on('error', reject);
  });
}

const router = express.Router();

router.get('/anteprima', async (req, res) => {
  try {
    const pagina = await scarica(String(req.query.url));
    const inizio = pagina.indexOf('<title>');
    const titolo = inizio < 0 ? pagina.slice(0, 80) : pagina.slice(inizio + 7, pagina.indexOf('</title>', inizio));
    res.json({ titolo: titolo.trim().slice(0, 200) });
  } catch {
    res.status(422).json({ errore: 'Anteprima non disponibile' });
  }
});

module.exports = router;
