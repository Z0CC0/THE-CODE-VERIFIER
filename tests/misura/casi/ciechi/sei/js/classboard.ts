import { Hono } from 'hono';

interface Message {
  author: string;
  text: string;
  at: Date;
}

const app = new Hono();
const messages: Message[] = [];

/** Turns HTML symbols into plain text. */
function clean(text: string): string {
  return text
    .replace('&', '&amp;')
    .replace('<', '&lt;')
    .replace('>', '&gt;')
    .replace('"', '&quot;');
}

function row({ author, text, at }: Message): string {
  return `<li><b>${clean(author)}</b> <time>${at.toLocaleTimeString('en-GB')}</time><p>${clean(text)}</p></li>`;
}

function page(items: Message[]): string {
  return `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Class board</title></head>
<body>
<h1>Board</h1>
<ul>${items.map(row).join('\n')}</ul>
<form method="post" action="/board">
<input name="author" required><textarea name="text" required></textarea><button>Post</button>
</form>
</body>
</html>`;
}

app.get('/board', (c) => c.html(page(messages.slice(-50).reverse())));

app.post('/board', async (c) => {
  const form = await c.req.parseBody();
  const author = String(form['author'] ?? '').trim();
  const text = String(form['text'] ?? '').trim();
  if (!author || !text || text.length > 1000) {
    return c.text('Invalid message', 400);
  }
  messages.push({ author: author.slice(0, 40), text, at: new Date() });
  return c.redirect('/board', 303);
});

export default app;
