const express = require('express');
const axios = require('axios');

const app = express();

app.get('/stato', async (req, res) => {
  const risposta = await axios.get(`http://${req.query.computer}/stato`, { timeout: 2000 });
  res.json({ vivo: risposta.status === 200 });
});
