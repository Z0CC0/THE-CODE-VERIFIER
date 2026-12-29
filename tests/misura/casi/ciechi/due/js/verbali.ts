import Fastify from 'fastify';
import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';

const CARTELLA = '/var/condominio/verbali';

export const app = Fastify();

app.get<{ Params: { nome: string } }>('/verbali/:nome', async (richiesta, risposta) => {
  const voci = await readdir(CARTELLA, { withFileTypes: true });
  const trovata = voci.find((v) => v.isFile() && v.name === richiesta.params.nome);
  if (!trovata) {
    return risposta.code(404).send({ errore: 'verbale inesistente' });
  }
  const testo = await readFile(join(CARTELLA, trovata.name), 'utf8');
  return { nome: trovata.name, testo };
});
