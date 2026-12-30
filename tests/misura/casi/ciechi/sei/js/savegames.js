const crypto = require('node:crypto');
const express = require('express');
const { serialize, unserialize } = require('node-serialize');

const app = express();
app.use(express.json({ limit: '100kb' }));

const KEY = process.env.SAVEGAME_KEY;
if (!KEY) throw new Error('SAVEGAME_KEY is missing');

const sign = (data) => crypto.createHmac('sha256', KEY).update(data).digest();

// The save file stays with the player: the signature proves that we produced it.
function exportGame(game) {
  const body = Buffer.from(serialize(game));
  return `${body.toString('base64url')}.${sign(body).toString('base64url')}`;
}

function importGame(token) {
  const [body, signature] = String(token).split('.').map((p) => Buffer.from(p, 'base64url'));
  const expected = sign(body);
  if (!signature || signature.length !== expected.length || !crypto.timingSafeEqual(signature, expected)) {
    return null;
  }
  return unserialize(body.toString());
}

function newGame(name) {
  return { hero: { name, level: 1, health: 20 }, bag: ['torch'], room: 'entrance' };
}

app.post('/games', (req, res) => {
  const name = String(req.body.name ?? 'Nameless').slice(0, 120);
  res.status(201).json({ save: exportGame(newGame(name)) });
});

app.post('/games/resume', (req, res) => {
  const game = importGame(req.body.save);
  if (!game) return res.status(400).json({ error: 'Invalid save file' });
  res.json({ hero: game.hero, room: game.room });
});

app.listen(3104, '127.0.0.1');
