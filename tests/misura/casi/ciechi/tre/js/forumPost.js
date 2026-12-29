import express from 'express';

const app = express();

const threads = [
  { id: 1, subject: 'Release schedule' },
  { id: 2, subject: 'Keyboard shortcuts' },
  { id: 3, subject: 'Dark theme feedback' },
];

const encode = (text) =>
  String(text).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

function searchForm(term) {
  return `<form action="/forum">
  <input type="search" name="term" value="${encode(term)}">
  <button>Search</button>
</form>`;
}

app.get('/forum', (req, res) => {
  const term = String(req.query.term ?? '');
  const found = threads.filter((t) => t.subject.toLowerCase().includes(term.toLowerCase()));
  const list = found
    .map((t) => `<li><a href="/forum/${t.id}">${encode(t.subject)}</a></li>`)
    .join('');
  res.send(`<!doctype html><html><body>${searchForm(term)}<ul>${list}</ul></body></html>`);
});

export default app;
