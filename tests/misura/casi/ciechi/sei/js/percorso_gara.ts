// app/api/gare/percorso/route.ts
import * as yaml from 'js-yaml';
import { NextResponse } from 'next/server';
import { z } from 'zod';

interface Punto {
  lat: number;
  lon: number;
}

const DIMENSIONE_MASSIMA = 32 * 1024;

// !punto [45.07, 7.68]
const tipoPunto = new yaml.Type('!punto', {
  kind: 'sequence',
  resolve: (dati: unknown) =>
    Array.isArray(dati) && dati.length === 2 && dati.every((n) => typeof n === 'number'),
  construct: ([lat, lon]: [number, number]): Punto => ({ lat, lon }),
});

const SCHEMA = yaml.CORE_SCHEMA.extend([tipoPunto]);

const Percorso = z.object({
  nome: z.string().min(1).max(80),
  tappe: z
    .array(z.object({ lat: z.number().min(-90).max(90), lon: z.number().min(-180).max(180) }))
    .min(2)
    .max(200),
});

function distanza(a: Punto, b: Punto): number {
  const rad = Math.PI / 180;
  const h =
    Math.sin(((b.lat - a.lat) * rad) / 2) ** 2 +
    Math.cos(a.lat * rad) * Math.cos(b.lat * rad) * Math.sin(((b.lon - a.lon) * rad) / 2) ** 2;
  return 2 * 6371 * Math.asin(Math.sqrt(h));
}

export async function POST(request: Request): Promise<NextResponse> {
  const testo = await request.text();
  if (testo.length > DIMENSIONE_MASSIMA) {
    return NextResponse.json({ errore: 'File troppo grande' }, { status: 413 });
  }
  let documento: unknown;
  try {
    documento = yaml.load(testo, { schema: SCHEMA });
  } catch {
    return NextResponse.json({ errore: 'YAML non valido' }, { status: 400 });
  }
  const esito = Percorso.safeParse(documento);
  if (!esito.success) {
    return NextResponse.json({ errore: 'Percorso incompleto' }, { status: 422 });
  }
  const { nome, tappe } = esito.data;
  const km = tappe.slice(1).reduce((somma, tappa, i) => somma + distanza(tappe[i]!, tappa), 0);
  return NextResponse.json({ nome, tappe: tappe.length, km: Math.round(km * 10) / 10 });
}
