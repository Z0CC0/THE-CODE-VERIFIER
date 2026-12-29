const express = require('express');

const router = express.Router();

router.get('/unsubscribe', async (req, res) => {
  const email = req.query.email;
  if (!email) {
    return res.status(400).send('Missing address');
  }
  await req.app.locals.mailingList.remove(email);
  res.send(`
    <html>
      <body>
        <h2>You have been unsubscribed</h2>
        <p>${email} will no longer receive our newsletter.</p>
      </body>
    </html>
  `);
});

module.exports = router;
