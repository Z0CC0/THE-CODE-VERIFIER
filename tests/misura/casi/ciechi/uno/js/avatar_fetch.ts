import express, { Request, Response } from 'express';

const app = express();
const AVATAR_HOSTS = new Set(['images.example.com', 'cdn.example.com']);

function parseAvatarUrl(input: unknown): URL | null {
  if (typeof input !== 'string') return null;
  try {
    const url = new URL(input);
    return url.protocol === 'https:' && AVATAR_HOSTS.has(url.hostname) ? url : null;
  } catch {
    return null;
  }
}

app.get('/avatar', async (req: Request, res: Response) => {
  const url = parseAvatarUrl(req.query.src);
  if (!url) return res.status(400).send('source not allowed');

  const upstream = await fetch(url, { redirect: 'error' });
  const bytes = Buffer.from(await upstream.arrayBuffer());
  res.type('image/png').send(bytes);
});

app.listen(3000);
