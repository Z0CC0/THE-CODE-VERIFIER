import http from 'node:http';

const ANNUNCI = [
  { titolo: 'Vendo bicicletta', zona: 'Centro' },
  { titolo: 'Cerco ripetizioni di matematica', zona: 'Stazione' },
  { titolo: 'Regalo scaffali', zona: 'Centro' },
];

const ENTITA = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
const testoHtml = (valore) => String(valore).replace(/[&<>"']/g, (c) => ENTITA[c]);

function modulo(zona, parola) {
  return `<form action="/bacheca">
<input name="zona" value="${testoHtml(zona)}" placeholder="Zona">
<input name="parola" value="${testoHtml(parola)}" placeholder="Parola">
<button>Cerca</button>
</form>`;
}

function elenco(annunci, parola) {
  if (annunci.length === 0) {
    return `<p>Nessun annuncio per «${testoHtml(parola)}».</p>`;
  }
  const voci = annunci.map((a) => `<li>${testoHtml(a.titolo)} (${testoHtml(a.zona)})</li>`);
  return `<ul>${voci.join('')}</ul>`;
}

function pagina(corpo) {
  return `<!doctype html><html lang="it"><head><meta charset="utf-8"><title>Bacheca</title></head><body>${corpo}</body></html>`;
}

function filtra(zona, parola) {
  return ANNUNCI.filter(
    (a) => (!zona || a.zona === zona) && a.titolo.toLowerCase().includes(parola.toLowerCase()),
  );
}

function leggiRichiesta(req) {
  try {
    return new URL(req.url, 'http://bacheca.example.com');
  } catch {
    return null;
  }
}

const server = http.createServer((req, res) => {
  const indirizzo = leggiRichiesta(req);
  if (req.method !== 'GET' || indirizzo?.pathname !== '/bacheca') {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Pagina non trovata');
    return;
  }
  const zona = indirizzo.searchParams.get('zona') ?? '';
  const parola = indirizzo.searchParams.get('parola') ?? '';
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(pagina(modulo(zona, parola) + elenco(filtra(zona, parola), parola)));
});

server.listen(3008, '127.0.0.1');
