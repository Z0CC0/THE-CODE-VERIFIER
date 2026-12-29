const express = require('express'); const fs = require('fs'); const path = require('path'); const cp = require('child_process'); const { Pool } = require('pg');
const app = express(); app.use(express.json()); const db = new Pool();
const prendi = (q, r, next) => { q.nome = q.params.nome; next(); };
app.get('/a/:nome', prendi, (q, r) => { cp.exec('git log ' + q.nome, (e, o) => r.end(o)); });
