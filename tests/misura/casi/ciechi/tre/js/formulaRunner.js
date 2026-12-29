const express = require('express');

const app = express();
app.use(express.json({ limit: '200kb' }));

function compileFormula(formula) {
  return new Function('row', `return (${formula});`);
}

function addColumn(rows, name, formula) {
  const compute = compileFormula(formula);
  return rows.map((row) => ({ ...row, [name]: compute(row) }));
}

app.post('/sheets/compute', (req, res) => {
  const { rows, column } = req.body;
  if (!Array.isArray(rows) || !column) {
    return res.status(400).json({ error: 'rows and column are required' });
  }
  try {
    return res.json({ rows: addColumn(rows, column.name, column.formula) });
  } catch (error) {
    return res.status(422).json({ error: error.message });
  }
});

module.exports = app;
