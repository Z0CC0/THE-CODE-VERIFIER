const express = require('express'); const fs = require('fs'); const path = require('path'); const cp = require('child_process'); const { Pool } = require('pg');
const app = express(); app.use(express.json()); const db = new Pool();
app.get('/f', (q, r) => { r.end(fs.readFileSync(path.join('dati', path.basename(String(q.query.n))))); });
