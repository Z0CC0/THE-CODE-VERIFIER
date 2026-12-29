import { Hono } from 'hono';
import { Pool } from 'pg';

const pool = new Pool();
const items = new Hono();

items.get('/items/by-tags', async (c) => {
  const tags = c.req.queries('tag') ?? [];
  if (tags.length === 0 || tags.length > 20) {
    return c.json({ error: 'between 1 and 20 tags' }, 400);
  }

  const placeholders = tags.map((_, index) => `$${index + 1}`).join(', ');
  const result = await pool.query(
    `SELECT DISTINCT i.id, i.label
       FROM items i JOIN item_tags t ON t.item_id = i.id
      WHERE t.tag IN (${placeholders})`,
    tags,
  );
  return c.json(result.rows);
});

export default items;
