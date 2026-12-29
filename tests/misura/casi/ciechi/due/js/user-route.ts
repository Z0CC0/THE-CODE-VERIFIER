import { NextRequest, NextResponse } from 'next/server';

const DIRECTORY_API = 'http://192.0.2.10:8080';

export async function GET(request: NextRequest) {
  const id = parseInt(request.nextUrl.searchParams.get('id') ?? '', 10);
  if (!Number.isSafeInteger(id) || id <= 0) {
    return NextResponse.json({ error: 'id must be a positive integer' }, { status: 400 });
  }

  const upstream = await fetch(`${DIRECTORY_API}/v1/users/${id}`, { cache: 'no-store' });
  if (upstream.status === 404) {
    return NextResponse.json({ error: 'no such user' }, { status: 404 });
  }
  const { name, department } = await upstream.json();
  return NextResponse.json({ name, department });
}
