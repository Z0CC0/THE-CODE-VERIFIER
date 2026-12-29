import Fastify from 'fastify';

export const app = Fastify();

interface Uscita {
  Querystring: { dest?: string; campagna?: string };
}

app.get<Uscita>('/clic', async (richiesta, risposta) => {
  const { dest, campagna = 'nessuna' } = richiesta.query;
  richiesta.log.info({ campagna }, 'clic registrato');

  if (!dest) {
    return risposta.redirect('/');
  }
  return risposta.redirect(dest);
});
