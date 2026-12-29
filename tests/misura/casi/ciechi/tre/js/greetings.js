const express = require('express');

const app = express();

function salutation(hour) {
  if (hour < 12) return 'Good morning';
  return hour < 18 ? 'Good afternoon' : 'Good evening';
}

function page(title, content) {
  return `<!doctype html>
<html>
  <head><title>Front desk</title></head>
  <body>
    <h1>${title}</h1>
    <main>${content}</main>
  </body>
</html>`;
}

app.get('/welcome', (req, res) => {
  const guest = req.query.guest || 'guest';
  const title = `${salutation(new Date().getHours())}, ${guest}`;
  res.send(page(title, '<p>Your room will be ready at 3 pm.</p>'));
});

app.get('/', (req, res) => {
  res.send(page('Front desk', '<p>Please sign in at the counter.</p>'));
});

module.exports = app;
