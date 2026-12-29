const express = require('express'); const fs = require('fs'); const path = require('path'); const cp = require('child_process'); const { Pool } = require('pg');
const app = express(); app.use(express.json()); const db = new Pool();
app.get('/x', (q, r) => { r.send('<h1>' + q.query.n + '</h1>'); });
