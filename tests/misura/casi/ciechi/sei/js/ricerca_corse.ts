// app/api/corse/route.ts
import { Prisma, PrismaClient } from '@prisma/client';
import { NextResponse, type NextRequest } from 'next/server';

const prisma = new PrismaClient();

interface Corsa {
  id: number;
  linea: string;
  partenza: string;
  arrivo: string;
  orario: Date;
}

interface Filtri {
  da: string | null;
  a: string | null;
  linee: string[];
}

function condizioni({ da, a, linee }: Filtri): Prisma.Sql {
  const parti: Prisma.Sql[] = [Prisma.sql`c.orario > now()`];
  if (da) parti.push(Prisma.sql`unaccent(c.partenza) ILIKE unaccent(${`${da}%`})`);
  if (a) parti.push(Prisma.sql`unaccent(c.arrivo) ILIKE unaccent(${`${a}%`})`);
  if (linee.length > 0) parti.push(Prisma.sql`c.linea IN (${Prisma.join(linee)})`);
  return Prisma.join(parti, ' AND ');
}

function cercaCorse(filtri: Filtri, quante: number): Promise<Corsa[]> {
  return prisma.$queryRaw<Corsa[]>`
    SELECT c.id, c.linea, c.partenza, c.arrivo, c.orario
    FROM corse c
    WHERE ${condizioni(filtri)}
    ORDER BY c.orario
    LIMIT ${quante}`;
}

export async function GET(request: NextRequest): Promise<NextResponse> {
  const parametri = request.nextUrl.searchParams;
  const filtri: Filtri = {
    da: parametri.get('da'),
    a: parametri.get('a'),
    linee: parametri.getAll('linea').slice(0, 20),
  };
  const quante = Math.min(Math.max(Number.parseInt(parametri.get('quante') ?? '20', 10) || 20, 1), 100);
  try {
    return NextResponse.json({ corse: await cercaCorse(filtri, quante) });
  } catch {
    return NextResponse.json({ errore: 'Ricerca non riuscita' }, { status: 500 });
  }
}
