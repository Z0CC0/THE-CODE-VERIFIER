const Fastify = require('fastify');

const ENTITIES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };

const BOOKS = [
  { id: 11, title: 'Bread & butter baking', year: 2014 },
  { id: 12, title: 'Mountain weather', year: 2019 },
  { id: 13, title: 'The small garden', year: 2021 },
];

function text(value) {
  return String(value).replace(/[&<>"']/g, (char) => ENTITIES[char]);
}

function resultItem(book) {
  return `<li><a href="/books/${book.id}" title="${text(book.title)}">${text(book.title)}</a> (${book.year})</li>`;
}

const app = Fastify();

app.get('/books', async (request, reply) => {
  const query = String(request.query.q ?? '');
  const found = BOOKS.filter((b) => b.title.toLowerCase().includes(query.toLowerCase()));
  return reply.type('text/html; charset=utf-8').send(`<!doctype html>
<html>
  <body>
    <form><input name="q" value="${text(query)}"></form>
    <h1>${found.length} results for ${text(query)}</h1>
    <ul>${found.map(resultItem).join('')}</ul>
  </body>
</html>`);
});

module.exports = app;
