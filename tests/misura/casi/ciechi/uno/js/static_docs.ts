import Fastify from 'fastify';
import { readFile } from 'node:fs/promises';
import path from 'node:path';

const app = Fastify();
const DOCS = path.resolve('content/docs');

function resolveDoc(page: string): string | null {
  const full = path.resolve(DOCS, page);
  const rel = path.relative(DOCS, full);
  if (rel === '' || rel.startsWith('..') || path.isAbsolute(rel)) return null;
  return full;
}

app.get<{ Querystring: { page?: string } }>('/docs', async (request, reply) => {
  const file = resolveDoc(request.query.page ?? 'index.md');
  if (!file) return reply.code(400).send({ error: 'bad page' });
  try {
    const text = await readFile(file, 'utf8');
    return reply.type('text/plain').send(text);
  } catch {
    return reply.code(404).send({ error: 'missing' });
  }
});

app.listen({ port: 3000 });
