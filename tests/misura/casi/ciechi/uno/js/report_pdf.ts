import type { NextApiRequest, NextApiResponse } from 'next';
import { spawn } from 'node:child_process';

const FORMATS = new Set(['A4', 'A5', 'Letter']);

export default function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== 'POST') {
    return res.status(405).end();
  }
  const format = String(req.body?.format ?? 'A4');
  if (!FORMATS.has(format)) {
    return res.status(400).json({ error: 'unsupported format' });
  }

  const child = spawn('wkhtmltopdf', ['--page-size', format, 'report.html', '-']);
  res.setHeader('Content-Type', 'application/pdf');
  child.stdout.pipe(res);
  child.on('error', () => res.status(500).end());
}
