import Fastify from 'fastify';
import pg from 'pg';

const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const app = Fastify({ logger: true });

function clean(value) {
  return String(value).replace(/['";]/g, '');
}

async function productsByCategory(category, term) {
  const { rows } = await pool.query(
    `SELECT id, name, price
       FROM products
      WHERE category_id = ${clean(category)}
        AND name ILIKE $1
      ORDER BY name
      LIMIT 50`,
    [`%${term}%`],
  );
  return rows;
}

app.get('/products', async (request, reply) => {
  const { category, term = '' } = request.query;
  if (!category) {
    return reply.code(400).send({ error: 'category is required' });
  }
  return productsByCategory(category, term);
});

export default app;
