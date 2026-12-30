import { lookup } from 'node:dns/promises';
import Fastify, { type FastifyInstance } from 'fastify';
import ipaddr from 'ipaddr.js';

interface WebhookTest {
  url: string;
  event: 'order.created' | 'order.paid';
}

interface DeliveryResult {
  status: number;
  durationMs: number;
  body: string;
}

const SAMPLE_PAYLOAD = { id: 'evt_sample', total: 4200, currency: 'EUR' };

async function assertPublicHost(url: URL): Promise<void> {
  const hostname = url.hostname.replace(/^\[|\]$/g, '');
  const addresses = await lookup(hostname, { all: true });
  for (const { address } of addresses) {
    // process() also unwraps IPv4 addresses mapped into IPv6
    if (ipaddr.process(address).range() !== 'unicast') {
      throw new Error('The webhook must point to a public host');
    }
  }
}

async function deliver({ url, event }: WebhookTest): Promise<DeliveryResult> {
  const target = new URL(url);
  if (!['http:', 'https:'].includes(target.protocol)) {
    throw new Error('Only http and https are supported');
  }
  await assertPublicHost(target);

  const query = new URLSearchParams({ event, sample: JSON.stringify(SAMPLE_PAYLOAD) });
  target.search = query.toString();
  const startedAt = performance.now();
  const response = await fetch(target, { signal: AbortSignal.timeout(8000) });
  const text = await response.text();
  return {
    status: response.status,
    durationMs: Math.round(performance.now() - startedAt),
    body: text.slice(0, 2000),
  };
}

export function buildServer(): FastifyInstance {
  const app = Fastify();
  app.post<{ Body: WebhookTest }>('/webhooks/test', async (request, reply) => {
    try {
      return await deliver(request.body);
    } catch (error) {
      return reply.code(422).send({ message: (error as Error).message });
    }
  });
  return app;
}
