const express = require('express');
const axios = require('axios');

const app = express();

app.get('/notifiche', async (req, res) => {
  const tenant = req.query.tenant;
  if (!tenant) {
    return res.status(400).json({ errore: 'tenant mancante' });
  }
  try {
    const risposta = await axios.get(`https://${tenant}.api.example.com/notifications`, {
      timeout: 5000,
    });
    res.json(risposta.data);
  } catch (errore) {
    res.status(502).json({ errore: errore.message });
  }
});

app.listen(3000);
