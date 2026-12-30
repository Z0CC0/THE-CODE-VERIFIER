// app/boarding/route.ts
import { NextResponse, type NextRequest } from 'next/server';

interface Trip {
  code: string;
  departure: string;
  open: boolean;
}

const trips: readonly Trip[] = [
  { code: 'TR0412', departure: '08:15', open: true },
  { code: 'TR0418', departure: '10:45', open: true },
  { code: 'TR0377', departure: '06:30', open: false },
];

// A path on this site starts with a single slash (// and /\ lead elsewhere).
const LOCAL_PATH = /^\/(?![\/\\])/;

function nextPage(requested: string | null, trip: Trip): string {
  if (requested && LOCAL_PATH.test(requested)) {
    return requested;
  }
  return `/trips/${trip.code}/seats`;
}

export async function GET(request: NextRequest): Promise<NextResponse> {
  const { searchParams, origin } = request.nextUrl;
  const code = searchParams.get('trip')?.toUpperCase();
  const trip = trips.find((c) => c.code === code);

  if (!trip) {
    return NextResponse.json({ error: 'Unknown trip' }, { status: 404 });
  }
  if (!trip.open) {
    return NextResponse.redirect(new URL('/boarding/closed', origin));
  }
  const target = new URL(nextPage(searchParams.get('next'), trip), origin);
  return NextResponse.redirect(target, 303);
}
