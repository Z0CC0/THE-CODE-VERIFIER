const { randomBytes } = require('crypto');

const sessioni = new Map();

function nuovaSessione(utente) {
  const token = randomBytes(32).toString('hex');
  sessioni.set(token, utente);
  return token;
}

module.exports = { nuovaSessione };
