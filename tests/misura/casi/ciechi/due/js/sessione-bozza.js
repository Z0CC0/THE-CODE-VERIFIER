const express = require('express');
const cookieParser = require('cookie-parser');
const serialize = require('node-serialize');

const router = express.Router();
router.use(cookieParser());

router.get('/bozza', (req, res) => {
  const salvata = req.cookies.bozza;
  if (!salvata) {
    return res.json({ bozza: null });
  }
  try {
    const testo = Buffer.from(salvata, 'base64').toString('utf8');
    const bozza = serialize.unserialize(testo);
    res.json({ bozza: { oggetto: bozza.oggetto, testo: bozza.testo } });
  } catch {
    res.status(400).json({ errore: 'bozza illeggibile' });
  }
});

module.exports = router;
