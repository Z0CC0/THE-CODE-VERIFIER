import { Hono } from 'hono';
import { html, raw } from 'hono/html';

export const banner = new Hono();

banner.get('/banner', (c) => {
  const message = c.req.query('message') ?? 'Welcome back';
  const tone = c.req.query('tone') === 'warning' ? 'warning' : 'info';

  return c.html(
    html`<div class="banner banner-${tone}">
      <span>${raw(message)}</span>
    </div>`,
  );
});
