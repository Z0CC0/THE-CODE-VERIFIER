const express = require('express');
const knex = require('knex')({ client: 'pg', connection: process.env.DATABASE_URL });

const router = express.Router();

router.get('/books', async (req, res, next) => {
  const title = String(req.query.title || '');
  const author = String(req.query.author || '');

  try {
    const query = knex('books').select('id', 'title', 'author').limit(50);
    if (title) {
      query.where('title', 'ilike', `%${title}%`);
    }
    if (author) {
      query.andWhere('author', author);
    }
    res.json(await query);
  } catch (error) {
    next(error);
  }
});

module.exports = router;
