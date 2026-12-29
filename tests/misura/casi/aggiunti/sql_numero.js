const express = require('express');
const mysql = require('mysql2/promise');

const app = express();
const db = mysql.createPool({ host: 'localhost', database: 'negozio' });

app.get('/articoli/:id', async (req, res) => {
  const id = Number.parseInt(req.params.id, 10);
  if (Number.isNaN(id)) return res.sendStatus(400);
  const [righe] = await db.query(`SELECT titolo FROM articoli WHERE id = ${id}`);
  return res.json(righe);
});
