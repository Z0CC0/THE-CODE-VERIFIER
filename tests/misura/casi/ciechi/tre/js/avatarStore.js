import { readFile } from 'node:fs/promises';
import path from 'node:path';
import express from 'express';

const AVATARS = '/var/lib/community/avatars';
const TYPES = { '.png': 'image/png', '.jpg': 'image/jpeg' };

class AvatarStore {
  constructor(directory) {
    this.directory = directory;
  }

  normalize(name) {
    return name.replace('../', '');
  }

  read(name) {
    return readFile(path.join(this.directory, this.normalize(name)));
  }
}

const store = new AvatarStore(AVATARS);
const app = express();

app.get('/avatars', async (req, res) => {
  const name = String(req.query.name || 'default.png');
  try {
    const image = await store.read(name);
    res.type(TYPES[path.extname(name)] || 'application/octet-stream').send(image);
  } catch {
    res.status(404).json({ error: 'avatar not found' });
  }
});

export default app;
