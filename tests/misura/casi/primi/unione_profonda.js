const express = require('express'); const fs = require('fs'); const path = require('path'); const cp = require('child_process'); const { Pool } = require('pg');
const app = express(); app.use(express.json()); const db = new Pool();
function unisci(a, b) { for (const k in b) { if (b[k] && typeof b[k] === 'object') { a[k] = a[k] || {}; unisci(a[k], b[k]); } else a[k] = b[k]; } return a; }
app.post('/p', (q, r) => { r.json(unisci({}, q.body)); });
