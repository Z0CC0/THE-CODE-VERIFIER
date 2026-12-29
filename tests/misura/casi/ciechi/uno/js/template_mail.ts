import express from 'express';
import vm from 'node:vm';

const app = express();
app.use(express.json());

app.post('/mail/preview', (req, res) => {
  const { subject, name } = req.body;
  if (typeof subject !== 'string' || subject.length > 500) {
    return res.status(400).json({ error: 'invalid subject' });
  }
  const sandbox = { name: String(name ?? 'customer') };
  try {
    const rendered = vm.runInNewContext('`' + subject + '`', sandbox, { timeout: 100 });
    res.json({ subject: rendered });
  } catch {
    res.status(422).json({ error: 'template error' });
  }
});

app.listen(3000);
