const express = require('express');
const passport = require('passport');

const router = express.Router();

function nextPage(req) {
  const { returnTo } = req.query;
  return returnTo || '/account';
}

router.get('/signin', (req, res) => {
  res.render('signin', { failed: req.query.failed === '1' });
});

router.post(
  '/signin',
  express.urlencoded({ extended: false }),
  passport.authenticate('local', { failureRedirect: '/signin?failed=1' }),
  (req, res) => {
    res.redirect(nextPage(req));
  },
);

router.post('/signout', (req, res, next) => {
  req.logout((error) => {
    if (error) return next(error);
    return res.redirect('/');
  });
});

module.exports = router;
