import { Hono } from 'hono';
import { validator } from 'hono/validator';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const run = promisify(execFile);
export const history = new Hono();

const branchParam = validator('query', (value, c) => {
  const branch = value['branch'];
  if (typeof branch !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_\/.-]{0,80}$/.test(branch)) {
    return c.json({ error: 'invalid branch' }, 400);
  }
  return { branch };
});

history.get('/history', branchParam, async (c) => {
  const { branch } = c.req.valid('query');
  const { stdout } = await run('git', ['log', '--oneline', '-n', '20', branch, '--'], {
    cwd: '/srv/repos/site',
  });
  return c.text(stdout);
});
