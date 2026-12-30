import { NextResponse, type NextRequest } from 'next/server';

const FIELDS = ['customer', 'date', 'time', 'place'] as const;
type FieldName = (typeof FIELDS)[number];

interface PreviewBody {
  template: string;
  appointment?: Partial<Record<FieldName, string>>;
}

const SAMPLE: Record<FieldName, string> = {
  customer: 'Sample customer',
  date: '14 May',
  time: '10:30',
  place: 'Main office',
};

const PLACEHOLDER = /\{\{\s*(\w{1,30})\s*\}\}/g;

class ReminderTemplate {
  constructor(private readonly source: string) {}

  /** Placeholders that do not match any field, to be shown in the editor. */
  unknownFields(): string[] {
    const names = [...this.source.matchAll(PLACEHOLDER)].map((match) => match[1]!);
    return [...new Set(names)].filter((name) => !(FIELDS as readonly string[]).includes(name));
  }

  render(values: ReadonlyMap<string, string>): string {
    return this.source.replace(PLACEHOLDER, (_match, name: string) => values.get(name) ?? '');
  }
}

function collectValues(appointment: PreviewBody['appointment']): Map<string, string> {
  return new Map(
    FIELDS.map((field) => [field, String(appointment?.[field] ?? SAMPLE[field]).slice(0, 100)]),
  );
}

export async function POST(request: NextRequest): Promise<NextResponse> {
  const body = (await request.json().catch(() => null)) as PreviewBody | null;
  if (typeof body?.template !== 'string' || body.template.length > 2000) {
    return NextResponse.json({ message: 'Template missing or too long' }, { status: 400 });
  }
  const template = new ReminderTemplate(body.template);
  return NextResponse.json({
    text: template.render(collectValues(body.appointment)),
    unknownFields: template.unknownFields(),
  });
}
