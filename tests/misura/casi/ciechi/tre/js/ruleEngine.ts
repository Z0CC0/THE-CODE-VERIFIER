import { runInNewContext } from 'node:vm';
import Fastify from 'fastify';

const RESERVED = ['require', 'process', 'import', 'eval', 'global'];

interface Order {
  total: number;
  country: string;
  items: string[];
}

interface RuleBody {
  rule: string;
  order: Order;
}

function evaluateRule(rule: string, order: Order): unknown {
  const word = RESERVED.find((reserved) => rule.includes(reserved));
  if (word) {
    throw new Error(`"${word}" cannot be used in a rule`);
  }
  return runInNewContext(rule, { order }, { timeout: 200 });
}

const app = Fastify();

app.post<{ Body: RuleBody }>('/discounts/test', async (request, reply) => {
  const { rule, order } = request.body;
  try {
    return { applies: Boolean(evaluateRule(String(rule), order)) };
  } catch (error) {
    return reply.code(422).send({ error: (error as Error).message });
  }
});

export default app;
