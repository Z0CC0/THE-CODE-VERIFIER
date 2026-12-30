const { exec } = require('node:child_process');
const express = require('express');

const app = express();
app.use(express.json());

const NOME_HOST = /^[a-z0-9][a-z0-9.-]{0,80}$/im;

const aule = {
  informatica: ['pc-01.lab.example.com', 'pc-02.lab.example.com'],
  chimica: ['pc-11.lab.example.com'],
};

function ping(host) {
  return new Promise((resolve) => {
    exec(`ping -c 1 -W 1 ${host}`, { timeout: 5000 }, (errore, stdout) => {
      const tempo = /time=([\d.]+)/.exec(stdout);
      resolve({ host, acceso: !errore, ms: tempo ? Number(tempo[1]) : null });
    });
  });
}

function elencoHost({ aula, host = [] }) {
  const richiesti = [...(aule[aula] ?? []), ...host];
  for (const nome of richiesti) {
    if (typeof nome !== 'string' || !NOME_HOST.test(nome)) {
      throw new RangeError('Nome del computer non valido');
    }
  }
  return richiesti.slice(0, 30);
}

app.post('/computer/stato', async (req, res) => {
  let richiesti;
  try {
    richiesti = elencoHost(req.body);
  } catch (err) {
    return res.status(400).json({ errore: err.message });
  }
  res.json(await Promise.all(richiesti.map(ping)));
});

app.listen(3102, '127.0.0.1');
