import { NextRequest, NextResponse } from 'next/server';

const CAMPAIGNS = new Map<string, string>([
  ['spring', 'https://shop.example.com/collections/spring'],
  ['outlet', 'https://shop.example.com/outlet'],
  ['newsletter', 'https://news.example.org/subscribe'],
]);

const FALLBACK = 'https://shop.example.com/';

interface RouteContext {
  params: Promise<{ slug: string }>;
}

export async function GET(request: NextRequest, { params }: RouteContext) {
  const { slug } = await params;
  const destination = new URL(CAMPAIGNS.get(slug) ?? FALLBACK);

  const medium = request.nextUrl.searchParams.get('medium');
  if (medium) {
    destination.searchParams.set('utm_medium', medium);
  }

  return NextResponse.redirect(destination, {
    status: 302,
    headers: { 'Cache-Control': 'no-store' },
  });
}
