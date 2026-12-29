const express = require('express');
const { exec } = require('child_process');

const app = express();

const RAPPORTI = {
  disco: 'df -h',
  memoria: 'free -m',
  attivita: 'uptime',
};

app.get('/sistema/:voce', (req, res) => {
  const { voce } = req.params;
  if (!Object.prototype.hasOwnProperty.call(RAPPORTI, voce)) {
    return res.status(404).send('rapporto sconosciuto');
  }
  exec(RAPPORTI[voce], (errore, uscita) => {
    if (errore) return res.status(500).send('errore');
    res.type('text/plain').send(uscita);
  });
});

app.listen(3000);
