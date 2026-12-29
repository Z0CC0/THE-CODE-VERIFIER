import express from 'express';

const SITE = new URL('https://portal.example.com/');

function sameSiteAddress(raw) {
  let target;
  try {
    target = new URL(raw, SITE);
  } catch {
    return SITE.href;
  }
  if (target.protocol !== SITE.protocol || target.host !== SITE.host) {
    return SITE.href;
  }
  return target.href;
}

function requireUser(req, res, next) {
  if (!req.session?.userId) {
    return res.redirect('/login');
  }
  return next();
}

const router = express.Router();

router.get('/login/done', requireUser, (req, res) => {
  const page = typeof req.query.page === 'string' ? req.query.page : '/';
  res.redirect(303, sameSiteAddress(page));
});

export default router;
