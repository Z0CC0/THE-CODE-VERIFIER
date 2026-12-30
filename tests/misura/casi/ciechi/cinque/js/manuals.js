import path from 'node:path';
import { Router } from 'express';

const MANUALS_DIR = '/srv/website/manuals';

/**
 * Public download area for product manuals.
 * Files are published by the documentation team, in one folder per product.
 */
export function manualsRouter({ logger, counters }) {
  const router = Router();

  function countDownload(file) {
    const product = file.split('/')[0];
    counters.set(product, (counters.get(product) ?? 0) + 1);
  }

  router.get('/download', (req, res, next) => {
    const { file } = req.query;
    if (typeof file !== 'string' || file.length > 200) {
      res.status(400).json({ message: 'Missing file name' });
      return;
    }

    const options = {
      root: MANUALS_DIR,
      dotfiles: 'deny',
      maxAge: '1d',
      headers: { 'Content-Disposition': 'attachment', 'X-Content-Type-Options': 'nosniff' },
    };

    res.sendFile(file, options, (error) => {
      if (!error) {
        countDownload(path.posix.normalize(file));
        return;
      }
      if (res.headersSent) {
        next(error);
        return;
      }
      logger.info({ status: error.status }, 'manual not sent');
      res.status(404).json({ message: 'Manual not found' });
    });
  });

  return router;
}
