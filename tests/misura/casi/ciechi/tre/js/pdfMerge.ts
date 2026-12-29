import { execSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import Router from '@koa/router';
import Koa from 'koa';
import bodyParser from 'koa-bodyparser';

const INBOX = '/srv/documents/inbox';
const FORBIDDEN = /[;&|<>]/;

interface MergeBody {
  files: string[];
}

function mergeDocuments(files: string[]): string {
  if (files.some((file) => FORBIDDEN.test(file))) {
    throw new Error('invalid file name');
  }
  const output = `merged-${randomUUID()}.pdf`;
  execSync(`pdfunite ${files.join(' ')} ${output}`, { cwd: INBOX, timeout: 30_000 });
  return output;
}

const router = new Router();

router.post('/documents/merge', (ctx) => {
  const { files } = ctx.request.body as MergeBody;
  try {
    ctx.status = 201;
    ctx.body = { file: mergeDocuments(files.map(String)) };
  } catch {
    ctx.status = 422;
    ctx.body = { error: 'documents could not be merged' };
  }
});

const app = new Koa();
app.use(bodyParser());
app.use(router.routes());

export default app;
