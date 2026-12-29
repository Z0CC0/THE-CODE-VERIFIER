import { execFile } from 'node:child_process';
import path from 'node:path';
import { promisify } from 'node:util';
import express from 'express';

const execFileAsync = promisify(execFile);
const VIDEOS = '/srv/videos';
const VIDEO_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

async function probe(id) {
  const { stdout } = await execFileAsync(
    'ffprobe',
    ['-v', 'error', '-show_format', '-of', 'json', path.join(VIDEOS, `${id}.mp4`)],
    { timeout: 15_000 },
  );
  return JSON.parse(stdout).format;
}

const app = express();

app.param('id', (req, res, next, id) => {
  if (!VIDEO_ID.test(id)) {
    return res.status(404).json({ error: 'video not found' });
  }
  return next();
});

app.get('/videos/:id/info', async (req, res) => {
  try {
    const { duration, size, bit_rate: bitRate } = await probe(req.params.id);
    res.json({ duration, size, bitRate });
  } catch {
    res.status(404).json({ error: 'video not found' });
  }
});

export default app;
