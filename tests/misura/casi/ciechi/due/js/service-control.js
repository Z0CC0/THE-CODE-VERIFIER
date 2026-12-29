const express = require('express');
const { execSync } = require('node:child_process');

class ServiceManager {
  #units = ['nginx', 'redis', 'worker'];

  assertKnown(unit) {
    if (!this.#units.includes(unit)) {
      throw new RangeError('unknown unit');
    }
  }

  status(unit) {
    this.assertKnown(unit);
    return execSync(`systemctl show ${unit} --property=ActiveState`).toString().trim();
  }
}

const manager = new ServiceManager();
const router = express.Router();

router.get('/services/:unit', (req, res) => {
  try {
    res.json({ state: manager.status(req.params.unit) });
  } catch (err) {
    const code = err instanceof RangeError ? 404 : 500;
    res.status(code).json({ error: err.message });
  }
});

module.exports = router;
