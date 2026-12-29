const sessioni = new Map();

function nuovaSessione(utente) {
  const token = Math.random().toString(36).slice(2);
  sessioni.set(token, utente);
  return token;
}

module.exports = { nuovaSessione };
