import { Hono } from 'hono';
import { html } from 'hono/html';
import type { HtmlEscapedString } from 'hono/utils/html';

interface Book {
  id: number;
  title: string;
  author: string;
}

type Fragment = HtmlEscapedString | Promise<HtmlEscapedString>;

const books: Book[] = [
  { id: 1, title: 'Bridges and arches', author: 'A. Example' },
  { id: 2, title: 'A field guide to clouds', author: 'B. Example' },
  { id: 3, title: 'Cooking for a crowd', author: 'C. Example' },
];

const layout = (title: string, content: Fragment): Fragment => html`<!doctype html>
<html lang="en">
  <head><meta charset="utf-8"><title>${title}</title></head>
  <body>${content}</body>
</html>`;

const bookItem = (book: Book): Fragment =>
  html`<li><a href="/books/${book.id}">${book.title}</a>, ${book.author}</li>`;

const results = (term: string, found: Book[]): Fragment => html`
  <form action="/books">
    <input type="search" name="q" value="${term}">
    <button>Search</button>
  </form>
  ${found.length > 0
    ? html`<ul>${found.map(bookItem)}</ul>`
    : html`<p>No books for “${term}”.</p>`}`;

const app = new Hono();

app.get('/books', (c) => {
  const term = (c.req.query('q') ?? '').slice(0, 100);
  const found = books.filter((book) => book.title.toLowerCase().includes(term.toLowerCase()));
  return c.html(layout(term ? `Results for ${term}` : 'Books', results(term, found)));
});

export default app;
