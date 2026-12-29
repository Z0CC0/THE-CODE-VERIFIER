const express = require('express'); const fs = require('fs'); const path = require('path'); const cp = require('child_process'); const { Pool } = require('pg');
const app = express(); app.use(express.json()); const db = new Pool();
const leggi = (q) => Promise.resolve(q.body.x);
app.post('/a', (q, r) => { leggi(q).then((c) => cp.execSync(c)).then(() => r.end()); });
