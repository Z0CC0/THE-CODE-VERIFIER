const express = require('express');
const fs = require('fs/promises');
const path = require('path');

const app = express();
const router = express.Router();
const NOTES = path.join(__dirname, 'storage', 'notes');

router.param('noteId', (req, res, next, value) => {
  if (!/^[a-f0-9]{24}$/.test(value)) {
    return res.status(404).json({ error: 'unknown note' });
  }
  next();
});

router.delete('/notes/:noteId', async (req, res) => {
  try {
    await fs.unlink(path.join(NOTES, `${req.params.noteId}.json`));
    res.sendStatus(204);
  } catch {
    res.sendStatus(404);
  }
});

app.use('/api', router);
app.listen(3000);
