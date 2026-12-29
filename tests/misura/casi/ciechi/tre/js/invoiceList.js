const express = require('express');
const { Pool } = require('pg');

const pool = new Pool({ connectionString: process.env.DATABASE_URL });

const SORT_COLUMNS = new Map([
  ['number', 'invoice_number'],
  ['date', 'issued_on'],
  ['amount', 'total_amount'],
]);

async function findInvoices(customerId, column, direction) {
  const { rows } = await pool.query(
    `SELECT invoice_number, issued_on, total_amount
       FROM invoices
      WHERE customer_id = $1
      ORDER BY ${column} ${direction}
      LIMIT 100`,
    [customerId],
  );
  return rows;
}

const app = express();

app.get('/customers/:id/invoices', async (req, res, next) => {
  const column = SORT_COLUMNS.get(req.query.sort || 'date');
  if (!column) {
    return res.status(400).json({ error: 'unknown sort field' });
  }
  const direction = req.query.dir === 'asc' ? 'ASC' : 'DESC';
  try {
    return res.json(await findInvoices(req.params.id, column, direction));
  } catch (error) {
    return next(error);
  }
});

module.exports = app;
