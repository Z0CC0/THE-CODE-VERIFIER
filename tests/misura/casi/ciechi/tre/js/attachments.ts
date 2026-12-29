import { createReadStream } from 'node:fs';
import { stat } from 'node:fs/promises';
import path from 'node:path';
import Fastify, { FastifyInstance } from 'fastify';

const STORAGE = process.env.ATTACHMENTS_DIR ?? '/srv/helpdesk/attachments';

interface AttachmentQuery {
  ticket: string;
  file: string;
}

function locate({ ticket, file }: AttachmentQuery): string {
  return path.join(STORAGE, String(Number(ticket)), file);
}

export function buildApp(): FastifyInstance {
  const app = Fastify();

  app.get<{ Querystring: AttachmentQuery }>('/attachments', async (request, reply) => {
    const location = locate(request.query);
    const info = await stat(location).catch(() => null);
    if (!info?.isFile()) {
      return reply.code(404).send({ error: 'attachment not found' });
    }
    return reply
      .type('application/octet-stream')
      .header('Content-Length', info.size)
      .send(createReadStream(location));
  });

  return app;
}
