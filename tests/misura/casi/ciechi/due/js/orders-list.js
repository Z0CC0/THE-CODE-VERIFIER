const express = require('express');
const { Pool } = require('pg');

const router = express.Router();
const pool = new Pool();

const SORTABLE = new Set(['created_at', 'total', 'status']);
const DIRECTIONS = new Set(['asc', 'desc']);

router.get('/orders', async (req, res, next) => {
  const sort = SORTABLE.has(req.query.sort) ? req.query.sort : 'created_at';
  const dir = DIRECTIONS.has(req.query.dir) ? req.query.dir : 'desc';
  try {
    const { rows } = await pool.query(
      `SELECT id, total, status FROM orders WHERE customer_id = $1 ORDER BY ${sort} ${dir} LIMIT 100`,
      [req.user.id]
    );
    res.json(rows);
  } catch (err) {
    next(err);
  }
});

module.exports = router;
