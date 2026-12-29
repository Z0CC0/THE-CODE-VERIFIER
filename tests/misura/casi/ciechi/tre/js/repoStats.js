const { exec } = require('node:child_process');
const { mkdtemp, rm } = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { promisify } = require('node:util');
const express = require('express');

const run = promisify(exec);
const app = express();
app.use(express.json());

async function cloneRepository(source, directory) {
  await run(`git clone --quiet --bare ${source} ${directory}`, { timeout: 60_000 });
}

async function countCommits(directory) {
  const { stdout } = await run('git rev-list --all --count', { cwd: directory });
  return Number(stdout.trim());
}

app.post('/stats', async (req, res) => {
  const { repository } = req.body;
  const directory = await mkdtemp(path.join(os.tmpdir(), 'stats-'));
  try {
    await cloneRepository(repository, directory);
    res.json({ repository, commits: await countCommits(directory) });
  } catch {
    res.status(422).json({ error: 'repository could not be read' });
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

module.exports = app;
