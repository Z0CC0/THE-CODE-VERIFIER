import Fastify from 'fastify';

const EMAIL_MAX_LENGTH = 254;
const EMAIL_PATTERN = /^([a-z0-9]+[._+-]?)+@([a-z0-9-]+\.)+[a-z]{2,}$/i;

class SubscriberList {
  #emails = new Map();

  add(email, topics) {
    const key = email.toLowerCase();
    const isNew = !this.#emails.has(key);
    this.#emails.set(key, { topics, since: new Date() });
    return isNew;
  }

  get size() {
    return this.#emails.size;
  }
}

function parseSubscription(body) {
  const email = String(body?.email ?? '').trim();
  if (email.length === 0 || email.length > EMAIL_MAX_LENGTH) {
    return { error: 'Email address is missing or too long' };
  }
  if (!EMAIL_PATTERN.test(email)) {
    return { error: 'Email address is not valid' };
  }
  const topics = Array.isArray(body.topics) ? body.topics.slice(0, 5).map(String) : [];
  return { email, topics };
}

export function buildServer(list = new SubscriberList()) {
  const app = Fastify({ bodyLimit: 16 * 1024 });

  app.post('/newsletter', async (request, reply) => {
    const { error, email, topics } = parseSubscription(request.body);
    if (error) return reply.code(400).send({ error });
    const created = list.add(email, topics);
    return reply.code(created ? 201 : 200).send({ subscribed: true });
  });

  return app;
}
