import { NextRequest, NextResponse } from 'next/server';

const SITO = 'https://app.example.com';

function risolvi(valore: string | null): URL {
  const predefinito = new URL('/inizio', SITO);
  if (!valore) return predefinito;
  try {
    const candidato = new URL(valore, SITO);
    return candidato.origin === SITO ? candidato : predefinito;
  } catch {
    return predefinito;
  }
}

export async function GET(request: NextRequest) {
  const destinazione = risolvi(request.nextUrl.searchParams.get('torna'));
  const risposta = NextResponse.redirect(destinazione.href, 307);
  risposta.cookies.delete('passaggio');
  return risposta;
}
