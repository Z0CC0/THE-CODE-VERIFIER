import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import Fastify from 'fastify';

const run = promisify(execFile);

// Checkout of the public documentation repository
const DOCS_REPO = '/srv/docs/handbook';
const SEPARATOR = '\u001f';

const app = Fastify({ logger: true });

async function historyOf(page, limit) {
  const { stdout } = await run(
    'git',
    [
      '-C', DOCS_REPO,
      'log',
      `--max-count=${limit}`,
      `--format=%h${SEPARATOR}%as${SEPARATOR}%s`,
      '--',
      page,
    ],
    { timeout: 5000, maxBuffer: 1024 * 1024 },
  );
  return stdout
    .split('\n')
    .filter(Boolean)
    .map((line) => {
      const [commit, date, subject] = line.split(SEPARATOR);
      return { commit, date, subject };
    });
}

const schema = {
  querystring: {
    type: 'object',
    required: ['page'],
    properties: {
      page: { type: 'string', minLength: 1, maxLength: 200 },
      limit: { type: 'integer', minimum: 1, maximum: 50, default: 10 },
    },
  },
};

app.get('/docs/history', { schema }, async (request, reply) => {
  const { page, limit } = request.query;
  try {
    return { page, history: await historyOf(page, limit) };
  } catch (error) {
    request.log.warn({ error }, 'git log failed');
    return reply.code(404).send({ message: 'No history for this page' });
  }
});

await app.listen({ port: 3010, host: '127.0.0.1' });
