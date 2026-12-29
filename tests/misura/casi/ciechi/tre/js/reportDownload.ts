import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { NextRequest, NextResponse } from 'next/server';

const REPORTS_DIR = path.join(process.cwd(), 'storage', 'reports');
const MONTH = /^\d{4}-(0[1-9]|1[0-2])$/;

function parseMonth(value: string | null): string {
  if (value === null || !MONTH.test(value)) {
    throw new RangeError('month must be written as YYYY-MM');
  }
  return value;
}

export async function GET(request: NextRequest) {
  let month: string;
  try {
    month = parseMonth(request.nextUrl.searchParams.get('month'));
  } catch (error) {
    return NextResponse.json({ error: (error as Error).message }, { status: 400 });
  }

  const filename = `report-${month}.pdf`;
  try {
    const content = await readFile(path.join(REPORTS_DIR, filename));
    return new NextResponse(new Uint8Array(content), {
      headers: {
        'Content-Type': 'application/pdf',
        'Content-Disposition': `attachment; filename="${filename}"`,
      },
    });
  } catch {
    return NextResponse.json({ error: 'report not available' }, { status: 404 });
  }
}
