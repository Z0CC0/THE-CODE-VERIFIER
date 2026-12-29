import axios from 'axios';
import express, { NextFunction, Request, Response } from 'express';

const CDN = 'cdn.example.com';

async function toDataUri(source: string): Promise<string> {
  const response = await axios.get<ArrayBuffer>(source, {
    responseType: 'arraybuffer',
    timeout: 8000,
    maxContentLength: 5 * 1024 * 1024,
  });
  const type = response.headers['content-type'] ?? 'application/octet-stream';
  return `data:${type};base64,${Buffer.from(response.data).toString('base64')}`;
}

const app = express();
app.use(express.json());

app.post('/images/inline', async (req: Request, res: Response, next: NextFunction) => {
  const source = String(req.body.source ?? '');
  if (!source.includes(CDN)) {
    res.status(403).json({ error: 'only images from the CDN are accepted' });
    return;
  }
  try {
    res.json({ dataUri: await toDataUri(source) });
  } catch (error) {
    next(error);
  }
});

export default app;
