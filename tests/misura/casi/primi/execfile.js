const express = require('express'); const fs = require('fs'); const path = require('path'); const cp = require('child_process'); const { Pool } = require('pg');
const app = express(); app.use(express.json()); const db = new Pool();
app.post('/a', (q, r) => { const n = Number(q.body.n); cp.execFile('convert', ['-resize', String(n), 'a.png', 'out.png'], () => r.end()); });
