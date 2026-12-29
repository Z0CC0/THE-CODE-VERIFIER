const express = require('express');
const axios = require('axios');
const Joi = require('joi');

const app = express();

const schema = Joi.object({
  base: Joi.string().valid('EUR', 'USD', 'GBP', 'CHF').required(),
  amount: Joi.number().positive().max(1000000).default(1),
});

app.get('/convert', async (req, res) => {
  const { error, value } = schema.validate(req.query);
  if (error) return res.status(400).json({ error: error.message });

  const { data } = await axios.get(`https://rates.example.com/latest/${value.base}`);
  res.json({ base: value.base, amount: value.amount, rates: data.rates });
});

app.listen(3000);
