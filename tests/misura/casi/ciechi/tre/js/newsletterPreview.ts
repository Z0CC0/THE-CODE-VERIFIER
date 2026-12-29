import Router from '@koa/router';
import Koa from 'koa';
import bodyParser from 'koa-bodyparser';

interface Issue {
  heading: string;
  intro: string;
  number: number;
}

class IssueRenderer {
  private header(issue: Issue): string {
    return `<header><small>Issue ${issue.number}</small><h1>${issue.heading}</h1></header>`;
  }

  render(issue: Issue): string {
    return [
      '<!doctype html><html><body>',
      this.header(issue),
      `<p class="intro">${issue.intro}</p>`,
      '</body></html>',
    ].join('\n');
  }
}

const renderer = new IssueRenderer();
const router = new Router();

router.post('/newsletter/preview', (ctx) => {
  const form = ctx.request.body as Record<string, string>;
  ctx.type = 'html';
  ctx.body = renderer.render({
    heading: form.heading ?? 'Untitled',
    intro: form.intro ?? '',
    number: Number(form.number) || 1,
  });
});

const app = new Koa();
app.use(bodyParser());
app.use(router.routes()).use(router.allowedMethods());

export default app;
