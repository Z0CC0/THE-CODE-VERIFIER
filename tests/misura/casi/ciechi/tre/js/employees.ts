import Fastify from 'fastify';
import { Pool } from 'pg';
import { z } from 'zod';

const pool = new Pool({ connectionString: process.env.DATABASE_URL });

const listQuery = z.object({
  department: z.string().min(1).max(60),
  orderBy: z.enum(['last_name', 'hired_on', 'office']).default('last_name'),
  page: z.coerce.number().int().min(1).max(1000).default(1),
});

type ListQuery = z.infer<typeof listQuery>;

const PAGE_SIZE = 25;

async function listEmployees({ department, orderBy, page }: ListQuery) {
  const offset = (page - 1) * PAGE_SIZE;
  const result = await pool.query(
    `SELECT id, first_name, last_name, office FROM employees
      WHERE department = $1
      ORDER BY ${orderBy} LIMIT ${PAGE_SIZE} OFFSET ${offset}`,
    [department],
  );
  return result.rows;
}

const app = Fastify();

app.get('/employees', async (request, reply) => {
  const parsed = listQuery.safeParse(request.query);
  if (!parsed.success) {
    return reply.code(400).send({ issues: parsed.error.issues });
  }
  return listEmployees(parsed.data);
});

export default app;
