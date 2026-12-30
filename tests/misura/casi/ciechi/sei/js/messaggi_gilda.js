const express = require('express');
const _ = require('lodash');

const app = express();
app.use(express.json({ limit: '20kb' }));

const gilde = new Map([
  ['lupi', { nome: 'Lupi del Nord', capo: 'Brina', membri: ['Brina', 'Orso', 'Selce'] }],
  ['corvi', { nome: 'Corvi di Cenere', capo: 'Fumo', membri: ['Fumo', 'Tizzone'] }],
]);

/**
 * Nei messaggi si scrivono i segnaposto ${nome}, ${gilda} e ${capo}.
 * I blocchi <% %> eseguono JavaScript e non sono ammessi.
 */
function preparaMessaggio(testo) {
  if (testo.includes('<%') || testo.includes('%>')) {
    throw new SyntaxError('Blocchi non ammessi nel messaggio');
  }
  return _.template(testo);
}

function perOgniMembro(gilda, modello) {
  return gilda.membri.map((nome) => ({
    a: nome,
    testo: modello({ nome, gilda: gilda.nome, capo: gilda.capo }),
  }));
}

app.post('/gilde/:id/messaggi', (req, res) => {
  const gilda = gilde.get(req.params.id);
  if (!gilda) return res.status(404).json({ errore: 'Gilda sconosciuta' });
  const testo = String(req.body.testo ?? '').trim();
  if (!testo || testo.length > 1000) {
    return res.status(400).json({ errore: 'Messaggio vuoto o troppo lungo' });
  }
  try {
    res.json({ messaggi: perOgniMembro(gilda, preparaMessaggio(testo)) });
  } catch (err) {
    res.status(400).json({ errore: `Messaggio non valido (${err.name})` });
  }
});

app.listen(3112, '127.0.0.1');
