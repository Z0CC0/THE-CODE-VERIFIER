import Fastify from 'fastify';
import formbody from '@fastify/formbody';
import Handlebars from 'handlebars';

interface EventForm {
  title?: string;
  place?: string;
  notes?: string;
}

const eventTemplate = Handlebars.compile<Required<EventForm>>(`<!doctype html>
<html>
  <head><title>{{title}}</title></head>
  <body>
    <h1>{{title}}</h1>
    <p>Where: <strong>{{place}}</strong></p>
    {{#if notes}}<blockquote>{{notes}}</blockquote>{{/if}}
  </body>
</html>`);

const app = Fastify();
app.register(formbody);

app.post<{ Body: EventForm }>('/events/preview', async (request, reply) => {
  const { title, place, notes } = request.body;
  const html = eventTemplate({
    title: String(title ?? 'New event'),
    place: String(place ?? 'To be announced'),
    notes: String(notes ?? ''),
  });
  return reply.type('text/html; charset=utf-8').send(html);
});

export default app;
