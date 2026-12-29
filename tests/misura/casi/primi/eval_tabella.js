const express = require('express'); const fs = require('fs'); const path = require('path'); const cp = require('child_process'); const { Pool } = require('pg');
const app = express(); app.use(express.json()); const db = new Pool();
const T = { somma: (a, b) => a + b };
app.get('/e', (q, r) => { const f = Object.hasOwn(T, q.query.f) ? T[q.query.f] : T.somma; r.json(f(1, 2)); });
