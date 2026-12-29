import Fastify from 'fastify';
import { Type, Static } from '@sinclair/typebox';

const Corpo = Type.Object({
  callback: Type.String({ pattern: '^https://api\\.example\\.com', maxLength: 300 }),
  evento: Type.String(),
});

export const app = Fastify();

app.post<{ Body: Static<typeof Corpo> }>(
  '/notifiche/prova',
  { schema: { body: Corpo } },
  async (richiesta) => {
    const { callback, evento } = richiesta.body;
    const risposta = await fetch(callback, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ evento }),
    });
    return { stato: risposta.status, corpo: await risposta.text() };
  },
);
