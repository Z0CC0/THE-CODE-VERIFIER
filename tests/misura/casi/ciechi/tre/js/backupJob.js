#!/usr/bin/env node
const { spawnSync } = require('node:child_process');

const DESTINATION = '/var/backups/shop';

const JOBS = {
  database: (label) => ['pg_dump', ['--format=custom', `--file=${DESTINATION}/db-${label}.dump`, 'shop']],
  uploads: (label) => ['tar', ['-czf', `${DESTINATION}/uploads-${label}.tgz`, '-C', '/srv/shop', 'uploads']],
};

function parseArguments(argv) {
  const [job, label = 'manual'] = argv;
  if (!job || !Object.hasOwn(JOBS, job)) {
    throw new Error(`usage: backupJob <${Object.keys(JOBS).join('|')}> [label]`);
  }
  if (!/^[a-z0-9-]{1,30}$/.test(label)) {
    throw new Error('label can contain only lowercase letters, digits and dashes');
  }
  return { job, label };
}

function main() {
  const { job, label } = parseArguments(process.argv.slice(2));
  const [command, args] = JOBS[job](label);
  const result = spawnSync(command, args, { stdio: 'inherit' });
  if (result.error) throw result.error;
  return result.status;
}

try {
  process.exitCode = main();
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
