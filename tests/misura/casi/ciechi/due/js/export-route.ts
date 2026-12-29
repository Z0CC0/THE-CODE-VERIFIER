import { NextResponse } from 'next/server';
import { readFile } from 'node:fs/promises';
import path from 'node:path';

const EXPORT_ROOT = path.join(process.cwd(), 'exports');

export async function GET(
  _request: Request,
  { params }: { params: Promise<{ month: string }> },
) {
  const { month } = await params;
  const value = Number(month);
  if (!Number.isInteger(value) || value < 1 || value > 12) {
    return NextResponse.json({ error: 'invalid month' }, { status: 400 });
  }

  const file = path.join(EXPORT_ROOT, `summary-${value}.csv`);
  try {
    const csv = await readFile(file, 'utf8');
    return new NextResponse(csv, { headers: { 'content-type': 'text/csv' } });
  } catch {
    return NextResponse.json({ error: 'not available' }, { status: 404 });
  }
}
