import { createReadStream } from 'node:fs';
import { readdir, stat } from 'node:fs/promises';
import path from 'node:path';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';

const EXPORTS_DIR = '/srv/accounting/exports';

interface ExportQuery {
  file: string;
}

interface ExportSummary {
  file: string;
  size: number;
  modified: string;
}

class ExportStore {
  constructor(private readonly root: string) {}

  open(file: string) {
    return createReadStream(path.join(this.root, file));
  }

  async list(): Promise<ExportSummary[]> {
    const names = await readdir(this.root);
    return Promise.all(
      names.map(async (file) => {
        const info = await stat(path.join(this.root, file));
        return { file, size: info.size, modified: info.mtime.toISOString() };
      }),
    );
  }
}

export default async function exportsPlugin(app: FastifyInstance): Promise<void> {
  const store = new ExportStore(EXPORTS_DIR);

  app.get('/exports', async () => ({ exports: await store.list() }));

  app.get(
    '/exports/download',
    async (request: FastifyRequest<{ Querystring: ExportQuery }>, reply: FastifyReply) => {
      const { file } = request.query;
      return reply
        .header('Content-Disposition', 'attachment')
        .type('text/csv; charset=utf-8')
        .send(store.open(file));
    },
  );
}
