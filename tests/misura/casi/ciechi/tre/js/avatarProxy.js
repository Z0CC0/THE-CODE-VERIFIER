import express from 'express';

const AVATAR_HOSTS = new Set(['avatars.example.com', 'photos.example.org']);
const IMAGE_TYPES = new Set(['image/png', 'image/jpeg', 'image/webp']);

function avatarSource(req, res, next) {
  let source;
  try {
    source = new URL(String(req.query.src));
  } catch {
    return res.status(400).json({ error: 'src is not a valid address' });
  }
  if (source.protocol !== 'https:' || !AVATAR_HOSTS.has(source.host)) {
    return res.status(403).json({ error: 'source not allowed' });
  }
  res.locals.source = source;
  return next();
}

const app = express();

app.get('/avatar', avatarSource, async (req, res) => {
  try {
    const upstream = await fetch(res.locals.source, {
      redirect: 'error',
      signal: AbortSignal.timeout(5000),
    });
    const type = upstream.headers.get('content-type');
    if (!upstream.ok || !IMAGE_TYPES.has(type)) {
      return res.status(502).json({ error: 'avatar not available' });
    }
    res.set('X-Content-Type-Options', 'nosniff').type(type);
    return res.send(Buffer.from(await upstream.arrayBuffer()));
  } catch {
    return res.status(502).json({ error: 'avatar not available' });
  }
});

export default app;
