const { Pool } = require('pg');

class Libri {
  constructor() {
    this.db = new Pool();
  }

  async elenco(ordina = 'titolo') {
    const { rows } = await this.db.query(`SELECT titolo, autore FROM libri ORDER BY ${ordina}`);
    return rows;
  }
}

module.exports = { Libri };
