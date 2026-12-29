import { NextRequest, NextResponse } from 'next/server';

interface Preview {
  title: string | null;
  description: string | null;
}

async function loadPage(address: string): Promise<string> {
  const response = await fetch(address, {
    headers: { Accept: 'text/html' },
    signal: AbortSignal.timeout(8000),
  });
  return response.text();
}

function parsePreview(html: string): Preview {
  const title = html.match(/<title[^>]*>([^<]*)<\/title>/i);
  const description = html.match(/<meta name="description" content="([^"]*)"/i);
  return {
    title: title ? title[1].trim() : null,
    description: description ? description[1] : html.slice(0, 200),
  };
}

export async function GET(request: NextRequest) {
  const link = request.nextUrl.searchParams.get('link');
  if (!link) {
    return NextResponse.json({ error: 'link is required' }, { status: 400 });
  }
  try {
    return NextResponse.json(parsePreview(await loadPage(link)));
  } catch {
    return NextResponse.json({ error: 'page not reachable' }, { status: 502 });
  }
}
