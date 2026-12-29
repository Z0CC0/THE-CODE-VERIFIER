const express = require('express');
const { execFile } = require('child_process');
const path = require('path');

const app = express();
app.use(express.json());

const IMAGE_NAME = /^[A-Za-z0-9_]+\.(png|jpg)$/;

app.post('/thumbnail', (req, res) => {
  const { image } = req.body;
  if (typeof image !== 'string' || !IMAGE_NAME.test(image)) {
    return res.status(400).json({ error: 'invalid image name' });
  }
  const source = path.join('uploads', image);
  const target = path.join('thumbs', image);
  execFile('convert', [source, '-resize', '200x200', target], (err) => {
    if (err) return res.status(500).json({ error: 'resize failed' });
    res.json({ thumbnail: target });
  });
});

app.listen(3000);
