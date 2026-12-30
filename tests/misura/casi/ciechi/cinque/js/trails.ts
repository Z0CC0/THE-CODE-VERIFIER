import { Hono } from 'hono';

interface Trail {
  id: number;
  name: string;
  description: string;
}

const trails: Trail[] = [
  {
    id: 1,
    name: 'Lake loop',
    description: 'An easy walk around the lake with benches, two picnic areas and a small harbour.',
  },
  {
    id: 2,
    name: 'North ridge',
    description: 'A steep path to the ridge. Good shoes are needed and there is no water on the way.',
  },
  {
    id: 3,
    name: 'Old railway',
    description: 'Flat gravel road on the former railway line, suitable for bikes and strollers.',
  },
];

type TrailField = keyof Pick<Trail, 'name' | 'description'>;

function matching(items: Trail[], pattern: RegExp, fields: TrailField[]): Trail[] {
  return items.filter((item) => fields.some((field) => pattern.test(item[field])));
}

const app = new Hono();

app.get('/trails', (c) => c.json(trails));

app.get('/trails/search', (c) => {
  const q = c.req.query('q') as string;
  const fields: TrailField[] = c.req.query('in') === 'name' ? ['name'] : ['name', 'description'];
  const found = matching(trails, new RegExp(q, 'i'), fields);
  return c.json({ total: found.length, trails: found });
});

export default app;
