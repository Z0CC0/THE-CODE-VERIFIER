const express = require('express'); const fs = require('fs'); const path = require('path'); const cp = require('child_process'); const { Pool } = require('pg');
const app = express(); app.use(express.json()); const db = new Pool();
const { MongoClient } = require('mongodb'); const m = new MongoClient('mongodb://localhost').db('a');
app.post('/login', async (q, r) => { const u = await m.collection('u').findOne({ nome: q.body.nome, password: q.body.password }); r.json(!!u); });
