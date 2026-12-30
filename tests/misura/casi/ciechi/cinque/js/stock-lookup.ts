import { Hono } from 'hono';
import { HTTPException } from 'hono/http-exception';

const REGIONS = ['eu', 'us', 'apac'] as const;
type Region = (typeof REGIONS)[number];

interface StockLevel {
  sku: string;
  available: number;
  warehouse: string;
}

const isRegion = (value: string): value is Region =>
  (REGIONS as readonly string[]).includes(value);

class StockClient {
  constructor(private readonly region: Region) {}

  private endpoint(sku: string): URL {
    const url = new URL(`https://stock-${this.region}.example.com/v2/levels`);
    url.searchParams.set('sku', sku);
    return url;
  }

  async levels(sku: string): Promise<StockLevel[]> {
    const response = await fetch(this.endpoint(sku), {
      headers: { Accept: 'application/json' },
      signal: AbortSignal.timeout(5000),
    });
    if (!response.ok) {
      throw new HTTPException(502, { message: 'Warehouse service unavailable' });
    }
    const { levels } = (await response.json()) as { levels: StockLevel[] };
    return levels.map(({ sku: code, available, warehouse }) => ({ sku: code, available, warehouse }));
  }
}

const app = new Hono();

app.get('/stock/:region/:sku', async (c) => {
  const { region, sku } = c.req.param();
  if (!isRegion(region)) {
    throw new HTTPException(404, { message: 'Unknown region' });
  }
  const levels = await new StockClient(region).levels(sku);
  return c.json({ region, levels });
});

export default app;
