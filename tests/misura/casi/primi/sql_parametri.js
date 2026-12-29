const express = require('express'); const fs = require('fs'); const path = require('path'); const cp = require('child_process'); const { Pool } = require('pg');
const app = express(); app.use(express.json()); const db = new Pool();
app.get('/a', async (q, r) => { const x = await db.query('select * from t where n=$1', [q.query.n]); r.json(x.rows); });
