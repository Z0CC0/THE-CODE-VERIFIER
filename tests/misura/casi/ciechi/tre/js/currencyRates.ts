import Fastify from 'fastify';

enum Provider {
  Central = 'central',
  Market = 'market',
}

const ENDPOINTS: Record<Provider, string> = {
  [Provider.Central]: 'https://rates.example.com/v1/daily',
  [Provider.Market]: 'https://market.example.org/api/quotes',
};

function toProvider(value: string): Provider | undefined {
  return Object.values(Provider).find((provider) => provider === value);
}

async function loadRate(provider: Provider, currency: string): Promise<number> {
  const response = await fetch(`${ENDPOINTS[provider]}/${currency}`, {
    signal: AbortSignal.timeout(5000),
  });
  if (!response.ok) throw new Error(`provider answered ${response.status}`);
  const { rate } = (await response.json()) as { rate: number };
  return rate;
}

const app = Fastify();

app.get<{ Params: { provider: string; currency: string } }>(
  '/rates/:provider/:currency',
  async (request, reply) => {
    const provider = toProvider(request.params.provider);
    const currency = request.params.currency.toUpperCase();
    if (!provider || !/^[A-Z]{3}$/.test(currency)) {
      return reply.code(404).send({ error: 'rate not available' });
    }
    return { provider, currency, rate: await loadRate(provider, currency) };
  },
);

export default app;
