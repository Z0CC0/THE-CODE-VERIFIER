import express, { Request, Response } from 'express';
import path from 'node:path';

const router = express.Router();
const ORIGINALS = '/srv/avatars/original';
const THUMBS = '/srv/avatars/thumbs';

router.get('/avatars', (req: Request, res: Response) => {
  const file = String(req.query.file ?? '');
  if (req.query.size === 'thumb') {
    if (!/^[\w-]+\.png$/.test(file)) {
      res.status(400).send('bad name');
      return;
    }
    res.sendFile(path.join(THUMBS, file));
    return;
  }
  res.sendFile(path.join(ORIGINALS, file));
});

export default router;
