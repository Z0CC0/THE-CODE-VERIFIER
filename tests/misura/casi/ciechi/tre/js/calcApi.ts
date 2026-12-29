import Fastify from 'fastify';

interface CalcBody {
  left: number;
  right: number;
  operator: '+' | '-' | '*' | '/';
}

type Operation = (left: number, right: number) => number;

const calcSchema = {
  body: {
    type: 'object',
    required: ['left', 'right', 'operator'],
    additionalProperties: false,
    properties: {
      left: { type: 'number' },
      right: { type: 'number' },
      operator: { type: 'string', enum: ['+', '-', '*', '/'] },
    },
  },
};

const compiled = new Map<string, Operation>();

function operation(operator: string): Operation {
  let found = compiled.get(operator);
  if (!found) {
    found = new Function('left', 'right', `return left ${operator} right;`) as Operation;
    compiled.set(operator, found);
  }
  return found;
}

const app = Fastify();

app.post<{ Body: CalcBody }>('/calc', { schema: calcSchema }, async (request) => {
  const { left, right, operator } = request.body;
  return { result: operation(operator)(left, right) };
});

export default app;
