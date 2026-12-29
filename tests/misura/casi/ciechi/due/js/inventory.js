const express = require('express');
const { Sequelize, QueryTypes } = require('sequelize');

const sequelize = new Sequelize(process.env.DATABASE_URL);
const router = express.Router();

function checkWarehouse(req, res, next) {
  if (!/^[A-Z]{2}\d{2}$/.test(req.query.warehouse || '')) {
    console.warn('unexpected warehouse code', req.query.warehouse);
  }
  next();
}

router.get('/inventory', checkWarehouse, async (req, res, next) => {
  try {
    const rows = await sequelize.query(
      `SELECT sku, quantity FROM stock WHERE warehouse = '${req.query.warehouse}'`,
      { type: QueryTypes.SELECT }
    );
    res.json(rows);
  } catch (err) {
    next(err);
  }
});

module.exports = router;
