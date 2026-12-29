const express = require('express'); const fs = require('fs'); const path = require('path'); const cp = require('child_process'); const { Pool } = require('pg');
const app = express(); app.use(express.json()); const db = new Pool();
app.get('/g', async (q, r) => { const x = await fetch(q.query.u); r.end(await x.text()); });
