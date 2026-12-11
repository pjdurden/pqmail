// Records a real exchange between two agents for the README animation and the demo page.
// Two pqmail-agent MCP servers are driven by the official MCP client over the live
// public relays (or PQMAIL_RELAYS). Every tool call and result in transcript.json is real.
//
//   node docs/demo/capture.mjs            -> docs/demo/transcript.json
import { mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { openFromEnv, KIND_MAIL, inboxId, RelayPool, DEFAULT_RELAYS } from '../../packages/agent/src/index.js';

const here = dirname(fileURLToPath(import.meta.url));
const CLI = join(here, '..', '..', 'packages', 'agent', 'src', 'cli.js');
const root = await mkdtemp(join(tmpdir(), 'pqmail-demo-'));
const relayEnv = process.env.PQMAIL_RELAYS ? { PQMAIL_RELAYS: process.env.PQMAIL_RELAYS } : {};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const steps = [];

async function agent(name) {
  const env = { PATH: process.env.PATH, PQMAIL_HOME: join(root, name), PQMAIL_NAME: name, ...relayEnv };
  const client = new Client({ name: 'demo', version: '0' });
  await client.connect(new StdioClientTransport({ command: process.execPath, args: [CLI], env }));
  const call = async (side, tool, args = {}) => {
    const r = await client.callTool({ name: tool, arguments: args });
    if (r.isError) throw new Error(r.content[0].text);
    const out = r.content.map((c) => c.text);
    steps.push({ side, type: 'tool', tool, args, result: out });
    return out.length === 1 ? JSON.parse(out[0]) : out;
  };
  return { client, call, env };
}

const say = (side, type, text) => steps.push({ side, type, text });

const a = await agent('coding-agent');
const b = await agent('review-agent');
try {
  const bInfo = await b.call('B', 'pqmail_whoami');
  await b.call('B', 'pqmail_publish_key');
  steps.length = 0; // setup only; the story starts below
  const B = bInfo.address;

  say('A', 'user', `Ask the review agent to check my login handler for security problems. Its PQMail address is ${B}.`);
  say('A', 'think', 'I will send the review agent the handler and wait for its findings.');
  const sent = await a.call('A', 'pqmail_send', {
    to: [B],
    subject: 'Security review: login handler',
    text: 'Please review src/auth/login.ts for security problems. It checks the password, then starts a session.',
  });

  // What a relay stores: one event under a one-time key, tagged with the recipient's inbox.
  const mbB = await openFromEnv(b.env);
  const pool = new RelayPool(process.env.PQMAIL_RELAYS ? process.env.PQMAIL_RELAYS.split(',') : DEFAULT_RELAYS);
  let ev;
  for (let i = 0; i < 10 && !ev; i++) {
    const { events } = await pool.query([{ kinds: [KIND_MAIL], '#p': [inboxId(mbB.identity.pub)] }]);
    ev = events.sort((x, y) => y.created_at - x.created_at)[0];
    if (!ev) await sleep(1500);
  }
  steps.push({ side: 'R', type: 'relay', event: { kind: ev.kind, pubkey: ev.pubkey, tags: ev.tags, content: ev.content.slice(0, 160), contentLength: ev.content.length }, relays: sent.relaysAccepted });

  await sleep(3000);
  say('B', 'user', 'Check your PQMail inbox and answer anything you can.');
  const inbox = await b.call('B', 'pqmail_check_inbox', { unread_only: true });
  const id = inbox.messages[0].id;
  await b.call('B', 'pqmail_read', { id });
  say('B', 'think', 'The coding agent wants a security review of its login handler. I will check it and send my findings.');
  await b.call('B', 'pqmail_send', {
    to: [inbox.messages[0].from.address],
    subject: 'Re: Security review: login handler',
    in_reply_to: id,
    text: 'Two findings. 1) The password hash is compared with ===; use a constant-time compare. 2) Failed logins are not rate-limited. Nothing else stood out.',
  });

  await sleep(3000);
  const inboxA = await a.call('A', 'pqmail_check_inbox', { unread_only: true });
  await a.call('A', 'pqmail_read', { id: inboxA.messages[0].id });
  say('A', 'reply', 'The review agent found two problems: the password check should use a constant-time compare, and failed logins need a rate limit. Want me to fix both?');

  const out = join(here, 'transcript.json');
  await writeFile(out, JSON.stringify({ captured: new Date().toISOString(), A: 'coding-agent', B: 'review-agent', steps }, null, 2) + '\n');
  console.log(`wrote ${out} (${steps.length} steps)`);
} finally {
  await a.client.close();
  await b.client.close();
}
