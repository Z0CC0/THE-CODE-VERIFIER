import { createReadStream } from 'node:fs';
import { stat } from 'node:fs/promises';
import path from 'node:path';
import Fastify, { type FastifyInstance } from 'fastify';

interface ReplayParams {
  '*': string;
}

interface ReplayFile {
  location: string;
  size: number;
}

class ReplayStore {
  private readonly root: string;

  constructor(folder: string) {
    this.root = path.resolve(folder);
  }

  private location(name: string): string | null {
    const full = path.resolve(this.root, name);
    const relative = path.relative(this.root, full);
    if (relative === '' || relative.startsWith('..') || path.isAbsolute(relative)) {
      return null;
    }
    return full;
  }

  async find(name: string): Promise<ReplayFile | null> {
    const location = this.location(name);
    if (location === null || path.extname(location) !== '.rep') return null;
    try {
      const info = await stat(location);
      return info.isFile() ? { location, size: info.size } : null;
    } catch {
      return null;
    }
  }
}

export function buildServer(folder: string): FastifyInstance {
  const server = Fastify();
  const store = new ReplayStore(folder);

  // /replay/season-3/final.rep
  server.get<{ Params: ReplayParams }>('/replay/*', async (request, reply) => {
    const replay = await store.find(request.params['*']);
    if (!replay) return reply.code(404).send({ error: 'Replay not found' });
    return reply
      .type('application/octet-stream')
      .header('content-length', replay.size)
      .send(createReadStream(replay.location));
  });

  return server;
}
