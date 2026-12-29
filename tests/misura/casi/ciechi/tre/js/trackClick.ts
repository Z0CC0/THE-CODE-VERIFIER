import Fastify, { FastifyRequest } from 'fastify';

interface ClickQuery {
  campaign?: string;
  to: string;
}

interface Click {
  campaign: string;
  destination: string;
  at: Date;
}

const clicks: Click[] = [];

function registerClick(query: ClickQuery): Click {
  const click: Click = {
    campaign: query.campaign ?? 'none',
    destination: query.to,
    at: new Date(),
  };
  clicks.push(click);
  return click;
}

const app = Fastify();

app.get('/click', async (request: FastifyRequest<{ Querystring: ClickQuery }>, reply) => {
  const click = registerClick(request.query);
  return reply.redirect(click.destination, 302);
});

app.get('/clicks/count', async () => ({ total: clicks.length }));

export default app;
