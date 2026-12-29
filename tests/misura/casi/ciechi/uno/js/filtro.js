const express = require('express');

const app = express();
app.use(express.json());

const items = [
  { name: 'keyboard', price: 45 },
  { name: 'monitor', price: 220 },
];

app.post('/items/filter', (req, res) => {
  const expression = String(req.body.where || 'true');
  if (/require|import/.test(expression)) {
    return res.status(400).json({ error: 'forbidden keyword' });
  }
  const predicate = new Function('item', `return (${expression});`);
  res.json(items.filter((item) => predicate(item)));
});

app.listen(3000);
