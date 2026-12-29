import { NextRequest, NextResponse } from 'next/server';

const SITE = 'https://www.example.com';
const ONE_YEAR = 60 * 60 * 24 * 365;

type Choice = 'all' | 'necessary';

function readChoice(value: string | null): Choice {
  return value === 'all' ? 'all' : 'necessary';
}

function landingPage(returnTo: string | null): string {
  if (returnTo && returnTo.startsWith(SITE)) {
    return returnTo;
  }
  return `${SITE}/`;
}

export async function GET(request: NextRequest) {
  const params = request.nextUrl.searchParams;
  const response = NextResponse.redirect(landingPage(params.get('return_to')));
  response.cookies.set('consent', readChoice(params.get('choice')), {
    httpOnly: true,
    secure: true,
    sameSite: 'lax',
    maxAge: ONE_YEAR,
  });
  return response;
}
