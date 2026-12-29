import { unlink } from 'node:fs/promises';
import path from 'node:path';
import express, { NextFunction, Request, Response } from 'express';
import { param, validationResult } from 'express-validator';

const UPLOADS = '/srv/gallery/uploads';

const photoName = param('name').matches(/^[a-z0-9_-]{1,64}\.(png|jpe?g|webp)$/);

function rejectInvalid(req: Request, res: Response, next: NextFunction): void {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    res.status(400).json({ errors: errors.array() });
    return;
  }
  next();
}

function requireEditor(req: Request, res: Response, next: NextFunction): void {
  if (res.locals.user?.role !== 'editor') {
    res.status(403).json({ error: 'editors only' });
    return;
  }
  next();
}

const router = express.Router();

router.get('/photos/:name', photoName, rejectInvalid, (req: Request, res: Response) => {
  res.sendFile(path.join(UPLOADS, req.params.name));
});

router.delete(
  '/photos/:name',
  requireEditor,
  photoName,
  rejectInvalid,
  async (req: Request, res: Response) => {
    await unlink(path.join(UPLOADS, req.params.name)).catch(() => undefined);
    res.status(204).end();
  },
);

export default router;
