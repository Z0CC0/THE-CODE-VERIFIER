import { writeFile } from 'node:fs/promises';
import path from 'node:path';
import express, { Request, Response, Router } from 'express';

const NOTES_DIR = '/srv/notes';

async function saveNote(filename: string, content: string): Promise<string> {
  const target = path.resolve(NOTES_DIR, filename);
  await writeFile(target, content, 'utf8');
  return target;
}

const router = Router();

router.post('/notes', async (req: Request, res: Response) => {
  const filename = String(req.body.filename ?? '');
  const content = String(req.body.content ?? '');
  if (!filename || content.length > 100_000) {
    res.status(400).json({ error: 'filename and content are required' });
    return;
  }

  const saved = await saveNote(filename, content);
  if (!saved.startsWith(NOTES_DIR + path.sep)) {
    res.status(400).json({ error: 'filename not allowed' });
    return;
  }
  res.status(201).json({ note: path.basename(saved) });
});

const app = express();
app.use(express.json());
app.use(router);

export default app;
