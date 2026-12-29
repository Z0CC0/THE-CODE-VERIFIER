import path from 'node:path';

export function percorsoSicuro(cartella: string, nome: string): string | null {
  const base = path.resolve(cartella);
  const pieno = path.resolve(base, nome);
  return pieno.startsWith(base + path.sep) ? pieno : null;
}
