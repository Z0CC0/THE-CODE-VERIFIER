import Fastify from 'fastify';
import { z } from 'zod';

const app = Fastify();

const Body = z.object({
  lang: z.enum(['it', 'en', 'fr', 'de']),
});

app.post('/language', async (request, reply) => {
  const parsed = Body.safeParse(request.body);
  if (!parsed.success) {
    return reply.code(400).send({ error: 'unsupported language' });
  }
  reply.header('set-cookie', `lang=${parsed.data.lang}; Path=/; SameSite=Lax`);
  return reply.redirect(`/${parsed.data.lang}/home`);
});

app.listen({ port: 3000 });
