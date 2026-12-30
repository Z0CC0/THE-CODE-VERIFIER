import { cookies } from 'next/headers';
import { NextResponse, type NextRequest } from 'next/server';
import { completeSignIn } from '@/lib/oauth';

const APP_URL = 'https://app.example.com';
const DEFAULT_PAGE = `${APP_URL}/dashboard`;

interface CallbackParams {
  code: string | null;
  state: string | null;
  next: string | null;
}

function readParams(request: NextRequest): CallbackParams {
  const { searchParams } = request.nextUrl;
  return {
    code: searchParams.get('code'),
    state: searchParams.get('state'),
    next: searchParams.get('next'),
  };
}

/** Accepts both "/projects/42" and the full address of a page of the app. */
function resolveNext(next: string | null): string {
  if (!next) return DEFAULT_PAGE;
  const target = next.startsWith('/') ? `${APP_URL}${next}` : next;
  return target.startsWith(APP_URL) ? target : DEFAULT_PAGE;
}

export async function GET(request: NextRequest): Promise<NextResponse> {
  const { code, state, next } = readParams(request);
  if (!code || !state) {
    return NextResponse.redirect(`${APP_URL}/login?error=missing_code`);
  }

  const session = await completeSignIn(code, state);
  if (!session) {
    return NextResponse.redirect(`${APP_URL}/login?error=expired`);
  }

  const jar = await cookies();
  jar.set('session', session.id, { httpOnly: true, secure: true, sameSite: 'lax', path: '/' });
  return NextResponse.redirect(resolveNext(next));
}
