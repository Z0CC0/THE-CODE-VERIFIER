// Imports a record from the partner library catalogues.
import { Hono } from 'hono';
import { HTTPException } from 'hono/http-exception';

const CATALOGUES = new Set([
  'catalogue.example.com',
  'opac.example.org',
  'records.libraries.example.net',
]);

const app = new Hono();

function recordUrl(text) {
  let url;
  try {
    url = new URL(text);
  } catch {
    throw new HTTPException(400, { message: 'Invalid address' });
  }
  // host includes the port, so only the default one goes through
  if (url.protocol !== 'https:' || !CATALOGUES.has(url.host)) {
    throw new HTTPException(403, { message: 'Not a partner catalogue' });
  }
  return url;
}

async function fetchRecord(url) {
  try {
    const response = await fetch(url, {
      headers: { Accept: 'application/json' },
      redirect: 'error',
      signal: AbortSignal.timeout(5000),
    });
    if (!response.ok) throw new Error(`status ${response.status}`);
    return await response.json();
  } catch {
    throw new HTTPException(502, { message: 'Catalogue not reachable' });
  }
}

app.post('/records/import', async (c) => {
  const { url } = await c.req.json();
  const record = await fetchRecord(recordUrl(url));
  return c.json({
    title: String(record?.title ?? ''),
    author: String(record?.author ?? ''),
    year: Number(record?.year) || null,
  });
});

export default app;
