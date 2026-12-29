import { NextRequest, NextResponse } from 'next/server';
import { sql } from '@vercel/postgres';
import { z } from 'zod';

const Filters = z.object({
  team: z.string().max(40),
  status: z.enum(['open', 'closed']),
});

export async function GET(request: NextRequest) {
  const params = request.nextUrl.searchParams;
  const parsed = Filters.safeParse({
    team: params.get('team'),
    status: params.get('status'),
  });
  if (!parsed.success) {
    return NextResponse.json({ error: 'bad filters' }, { status: 400 });
  }

  const order = params.get('order') ?? 'id';
  const { rows } = await sql.query(
    `SELECT id, subject FROM tickets WHERE team = $1 AND status = $2 ORDER BY ${order}`,
    [parsed.data.team, parsed.data.status],
  );
  return NextResponse.json(rows);
}
