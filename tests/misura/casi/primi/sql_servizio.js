const express = require('express'); const fs = require('fs'); const path = require('path'); const cp = require('child_process'); const { Pool } = require('pg');
const app = express(); app.use(express.json()); const db = new Pool();
class Repo { constructor(d) { this.d = d; } per(c, v) { return this.d.query('select * from t where ' + c + '=$1', [v]); } }
const repo = new Repo(db);
app.get('/a', async (q, r) => { const { campo, v } = q.query; r.json((await repo.per(campo, v)).rows); });
