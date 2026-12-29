const express = require('express'); const fs = require('fs'); const path = require('path'); const cp = require('child_process'); const { Pool } = require('pg');
const app = express(); app.use(express.json()); const db = new Pool();
app.get('/f', (q, r) => { const b = path.resolve('dati'); const p = path.resolve(b, String(q.query.n)); if (!p.startsWith(b + path.sep)) return r.sendStatus(403); r.end(fs.readFileSync(p)); });
