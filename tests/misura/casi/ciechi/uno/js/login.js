const express = require('express');
const session = require('express-session');

const app = express();
app.use(express.urlencoded({ extended: false }));
app.use(session({ secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false }));

const SITE = 'https://www.example.com';

app.post('/session', (req, res) => {
  req.session.email = req.body.email;
  const returnTo = String(req.body.returnTo || SITE);
  if (returnTo.startsWith(SITE)) {
    return res.redirect(returnTo);
  }
  res.redirect('/');
});

app.listen(3000);
