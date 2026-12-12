// Two agents coordinate over PQMail with no network: a file:// relay in a temp dir.
// Run: node examples/two-agents-local/run.mjs   (Node 22+, after `npm install` in the repo)
import { mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Mailbox, RelayPool } from '../../packages/agent/src/index.js';

const dir = await mkdtemp(join(tmpdir(), 'pqmail-ex-'));
const open = (name) =>
  Mailbox.open({ home: join(dir, name), name, pool: new RelayPool([`file://${join(dir, 'relay')}`]) });

const planner = await open('planner');
const worker = await open('worker');
await planner.publishKey();
await worker.publishKey();

await planner.send({ to: [worker.address], subject: 'task', text: 'Summarise the README in one line.' });
const { new: tasks } = await worker.fetch();
const task = await worker.get(tasks[0].id);
console.log(`worker got: "${task.text}" from ${task.from.address}`);

await worker.send({ to: [task.from.address], subject: 're: task', text: 'Done: encrypted mail for agents.', inReplyTo: task.id });
const { new: replies } = await planner.fetch();
console.log(`planner got: "${(await planner.get(replies[0].id)).text}"`);
