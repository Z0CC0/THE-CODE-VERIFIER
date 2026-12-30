'use strict';
const dns = require('node:dns');
const https = require('node:https');
const net = require('node:net');
const express = require('express');

const app = express();
const RETI_RISERVATE = new net.BlockList();
for (const [rete, prefisso] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
  ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.168.0.0', 16],
  ['198.18.0.0', 15], ['224.0.0.0', 4], ['240.0.0.0', 4], ['168.63.129.16', 32],
]) {
  RETI_RISERVATE.addSubnet(rete, prefisso, 'ipv4');
}

// Passata a https.request al posto della risoluzione dei nomi predefinita.
function risolviPubblico(host, opzioni, fatto) {
  dns.lookup(host, { family: 4, all: true }, (errore, indirizzi) => {
    if (errore) return fatto(errore);
    if (!indirizzi.length || indirizzi.some(({ address }) => RETI_RISERVATE.check(address, 'ipv4'))) {
      return fatto(new Error('host non raggiungibile'));
    }
    if (opzioni.all) return fatto(null, indirizzi);
    return fatto(null, indirizzi[0].address, indirizzi[0].family);
  });
}

function leggiIndirizzo(testo) {
  const indirizzo = new URL(String(testo));
  const host = indirizzo.hostname.replace(/^\[|\]$/g, '');
  if (indirizzo.protocol !== 'https:' || indirizzo.port !== '' || net.isIP(host) !== 0) {
    throw new TypeError('serve un indirizzo https con un nome di dominio');
  }
  return indirizzo;
}

function certificatoDi(indirizzo) {
  return new Promise((resolve, reject) => {
    const opzioni = { method: 'HEAD', lookup: risolviPubblico, agent: false, timeout: 5000 };
    const richiesta = https.request(indirizzo, opzioni, (risposta) => {
      const { valid_to: scade } = risposta.socket.getPeerCertificate();
      risposta.resume();
      resolve({ stato: risposta.statusCode, scade });
    });
    richiesta.on('timeout', () => richiesta.destroy(new Error('tempo scaduto')));
    richiesta.on('error', reject);
    richiesta.end();
  });
}

app.get('/certificato', async (req, res) => {
  try {
    res.json(await certificatoDi(leggiIndirizzo(req.query.sito)));
  } catch {
    res.status(400).json({ errore: 'sito non controllabile' });
  }
});

app.listen(3005, '127.0.0.1');
