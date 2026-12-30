// app/escursioni/anteprima/route.ts
import DOMPurify from 'isomorphic-dompurify';
import { marked } from 'marked';
import type { NextRequest } from 'next/server';

const LUNGHEZZA_MASSIMA = 20_000;

const REGOLE = {
  USE_PROFILES: { html: true },
  FORBID_TAGS: ['style', 'form', 'input', 'button', 'textarea', 'select'],
  FORBID_ATTR: ['style'],
};

function inHtml(note: string): string {
  const grezzo = marked.parse(note, { async: false, gfm: true, breaks: true });
  return DOMPurify.sanitize(grezzo, REGOLE);
}

function pagina(contenuto: string): string {
  return [
    '<!doctype html>',
    '<html lang="it"><head><meta charset="utf-8"><title>Note di escursione</title></head>',
    `<body><article>${contenuto}</article></body></html>`,
  ].join('\n');
}

export async function POST(request: NextRequest): Promise<Response> {
  const modulo = await request.formData();
  const note = modulo.get('note');
  if (typeof note !== 'string' || note.length > LUNGHEZZA_MASSIMA) {
    return new Response('Note mancanti o troppo lunghe', { status: 400 });
  }
  return new Response(pagina(inHtml(note)), {
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'X-Content-Type-Options': 'nosniff',
    },
  });
}
