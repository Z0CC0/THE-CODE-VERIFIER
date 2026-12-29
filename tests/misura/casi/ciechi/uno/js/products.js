const express = require('express');
const mysql = require('mysql2/promise');

const router = express.Router();
const pool = mysql.createPool({ host: 'localhost', user: 'shop', database: 'shop' });

router.get('/products', async (req, res, next) => {
  const category = String(req.query.category || 'all');
  const maxPrice = String(req.query.max || '1000');
  try {
    const [rows] = await pool.execute(
      'SELECT id, title, price FROM products WHERE category = ? AND price <= ?',
      [category, maxPrice]
    );
    res.json(rows);
  } catch (err) {
    next(err);
  }
});

module.exports = router;
