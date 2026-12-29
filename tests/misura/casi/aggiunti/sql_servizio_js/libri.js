const { Pool } = require('pg');

const COLONNE = new Set(['titolo', 'autore', 'anno']);

class Libri {
  constructor() {
    this.db = new Pool();
  }

  async elenco(ordina = 'titolo') {
    if (!COLONNE.has(ordina)) {
      throw new RangeError('colonna sconosciuta');
    }
    const { rows } = await this.db.query(`SELECT titolo, autore FROM libri ORDER BY ${ordina}`);
    return rows;
  }
}

module.exports = { Libri };
