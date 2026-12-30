import { NextResponse, type NextRequest } from 'next/server';
import yaml from 'js-yaml';

export const runtime = 'nodejs';

const MAX_LENGTH = 64 * 1024;
const MAX_STEPS = 50;

interface PipelineStep {
  name: string;
  image: string;
  retries: number;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function toStep(value: unknown, index: number): PipelineStep {
  if (!isRecord(value) || typeof value.name !== 'string' || typeof value.image !== 'string') {
    throw new TypeError(`Step ${index + 1} needs a name and an image`);
  }
  const retries = typeof value.retries === 'number' ? value.retries : 0;
  return { name: value.name, image: value.image, retries: Math.min(Math.max(retries, 0), 5) };
}

function parsePipeline(source: string): PipelineStep[] {
  const document = yaml.load(source, { schema: yaml.CORE_SCHEMA }) as unknown;
  if (!isRecord(document) || !Array.isArray(document.steps)) {
    throw new TypeError('The file needs a list of steps');
  }
  if (document.steps.length > MAX_STEPS) {
    throw new TypeError('Too many steps');
  }
  return document.steps.map(toStep);
}

export async function POST(request: NextRequest): Promise<NextResponse> {
  const source = await request.text();
  if (source.length > MAX_LENGTH) {
    return NextResponse.json({ message: 'File too large' }, { status: 413 });
  }
  try {
    const steps = parsePipeline(source);
    return NextResponse.json({ valid: true, steps });
  } catch (error) {
    const message = error instanceof TypeError ? error.message : 'The file is not valid YAML';
    return NextResponse.json({ valid: false, message }, { status: 422 });
  }
}
