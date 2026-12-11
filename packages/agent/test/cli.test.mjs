// The command line publishes the key on first use, so a mailbox made by `whoami` is reachable.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { pathToFileURL, fileURLToPath } from 'node:url';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const CLI = join(dirname(fileURLToPath(import.meta.url)), '..', 'src', 'cli.js');
const run = promisify(execFile);

test('a mailbox created from the command line can be written to without running publish', async () => {
  const root = await mkdtemp(join(tmpdir(), 'pqmail-cli-'));
  const relay = pathToFileURL(join(root, 'relay')).href;
  const cli = (name, ...args) => run(process.execPath, [CLI, ...args], {
    env: { PATH: process.env.PATH, PQMAIL_HOME: join(root, name), PQMAIL_NAME: name, PQMAIL_RELAYS: relay },
  }).then((r) => r.stdout);

  const bob = await cli('bob', 'whoami');
  const address = bob.match(/^address:\s+([0-9a-f]{32})$/m)[1];
  assert.match(bob, /^published:\s+\d{4}-/m);

  assert.match(await cli('alice', 'send', address, 'hello from the shell'), /^sent [0-9a-f]+ to bob/);
  const inbox = await cli('bob', 'inbox');
  assert.match(inbox, /^1 new, 0 rejected/);
  assert.match(inbox, /alice <[0-9a-f]{32}>\s+hello from the shell/);
});
