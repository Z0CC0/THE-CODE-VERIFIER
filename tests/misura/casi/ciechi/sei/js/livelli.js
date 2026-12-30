// Importazione dei livelli creati dai giocatori con l'editor (file YAML).
const express = require('express');
const yaml = require('js-yaml');
const tipiJs = require('js-yaml-js-types');

const router = express.Router();

// i filtri della chat di livello sono espressioni regolari: serve !!js/regexp
const SCHEMA = yaml.DEFAULT_SCHEMA.extend(tipiJs.all);

const livelli = new Map();

function leggiLivello(testo) {
  if (testo.includes('!!js/function') || testo.includes('!!js/undefined')) {
    throw new yaml.YAMLException('tipo non ammesso');
  }
  const livello = yaml.load(testo, { schema: SCHEMA });
  if (!livello || !Array.isArray(livello.stanze)) {
    throw new yaml.YAMLException('mancano le stanze');
  }
  return livello;
}

function riassunto(livello) {
  return {
    titolo: `${livello.titolo} (${livello.stanze.length} stanze)`,
    difficolta: Number(livello.difficolta) || 1,
    filtri: (livello.filtri ?? []).filter((f) => f instanceof RegExp).length,
  };
}

router.post('/livelli', express.text({ type: 'application/yaml', limit: '64kb' }), (req, res) => {
  try {
    const livello = leggiLivello(req.body);
    const scheda = riassunto(livello);
    livelli.set(livelli.size + 1, livello);
    res.status(201).json(scheda);
  } catch (err) {
    if (!(err instanceof yaml.YAMLException)) throw err;
    res.status(400).json({ errore: 'Livello non valido' });
  }
});

module.exports = router;
