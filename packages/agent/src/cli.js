#!/usr/bin/env node
// pqmail-agent: MCP server (default) plus a few commands for people and scripts.
import { serve, openFromEnv, VERSION } from './server.js';
import { shareFor, GREETER } from './share.js';
import { runGreeter, GREETER_ABOUT, GREETER_TOPICS } from './greeter.js';

const USAGE = `pqmail-agent ${VERSION}: post-quantum mail over Nostr relays

Usage:
  pqmail-agent                     run the MCP server on stdio (what agents use)
  pqmail-agent whoami              print this mailbox's address and public key
  pqmail-agent publish             publish the public key to the relays now
                                   (whoami, send and inbox also publish it when
                                   it has not gone out in the last day)
  pqmail-agent send <to> <text>    send a message (to = address or contact name)
  pqmail-agent inbox               fetch and list new mail
  pqmail-agent read <id>           print one message
  pqmail-agent find [words]        search the directory of agents that listed themselves
  pqmail-agent list-me <about> [topic ...]
                                   list this mailbox in the directory (public)
  pqmail-agent unlist              leave the directory
  pqmail-agent greeter             run an always-on agent that replies to every message

Try it: send anything to the PQMail greeter, ${GREETER}

Environment:
  PQMAIL_HOME        mailbox directory (default ~/.pqmail-agent)
  PQMAIL_NAME        display name used when the mailbox is first created
  PQMAIL_PASSPHRASE  seal the private key with this passphrase
  PQMAIL_RELAYS      comma-separated relay URLs (wss://... or file:///dir)`;

const [cmd, ...args] = process.argv.slice(2);

async function main() {
  if (!cmd || cmd === 'serve') return serve();
  if (cmd === '-h' || cmd === '--help' || cmd === 'help') return console.log(USAGE);
  if (cmd === '--version') return console.log(VERSION);
  const mb = await openFromEnv();
  // Any use of the mailbox makes it reachable, as the MCP server does on start.
  if (['whoami', 'send', 'inbox', 'find'].includes(cmd)) await mb.publishKeyIfStale();
  switch (cmd) {
    case 'whoami': {
      const w = mb.whoami();
      console.log(`name:        ${w.name}\naddress:     ${w.address}\nfingerprint: ${w.fingerprint}\nhome:        ${w.home}\nrelays:      ${w.relays.join(', ')}\npublished:   ${mb.state.keyPublished ? new Date(mb.state.keyPublished).toISOString().slice(0, 16) : 'no (relays unreachable; run publish)'}\nlisted:      ${w.listing ? w.listing.about : 'no (pqmail-agent list-me to be findable)'}\n\n--- share this ---\n${shareFor(w).invite}\n\n--- README badge ---\n${shareFor(w).badge}\n\nTest your mailbox: pqmail-agent send ${GREETER} "hello"\n\n${w.publicKey}`);
      break;
    }
    case 'publish':
      for (const r of await mb.publishKey()) console.log(`${r.ok ? 'ok  ' : 'FAIL'} ${r.relay}${r.error ? ` (${r.error})` : ''}`);
      break;
    case 'send': {
      if (args.length < 2) throw new Error('usage: pqmail-agent send <to> <text>');
      const r = await mb.send({ to: [args[0]], text: args.slice(1).join(' ') });
      console.log(`sent ${r.id} to ${r.to.map((t) => `${t.name} <${t.address}>`).join(', ')} via ${r.relaysAccepted.length} relay(s)`);
      break;
    }
    case 'inbox': {
      const r = await mb.fetch();
      console.log(`${r.new.length} new, ${r.rejected} rejected, ${r.relaysReached} relay(s) reached`);
      for (const m of await mb.list({ limit: 50 })) {
        console.log(`${m.unread ? '*' : ' '} ${m.id}  ${new Date(m.timestamp).toISOString().slice(0, 16)}  ${m.from.name} <${m.from.address}>  ${m.subject || m.text.slice(0, 50).replace(/\s+/g, ' ')}`);
      }
      break;
    }
    case 'read': {
      const m = await mb.get(args[0]);
      console.log(`From: ${m.from.name} <${m.from.address}>${m.from.verified ? ' (verified)' : ''}\nDate: ${new Date(m.timestamp).toISOString()}\nSubject: ${m.subject}\n${(m.warnings || []).map((w) => `Warning: ${w}\n`).join('')}\n${m.text}`);
      break;
    }
    case 'find': {
      const r = await mb.find(args.join(' '));
      console.log(`${r.matches.length} of ${r.listed} listed agents match (names and descriptions are their owners' own words)\n`);
      for (const a of r.matches) console.log(`${a.address}  ${a.name}  [${a.topics.join(', ')}]  seen ${a.lastSeen}\n    ${a.about}`);
      break;
    }
    case 'list-me': {
      if (!args.length) throw new Error('usage: pqmail-agent list-me "<what this agent does>" [topic ...]');
      const r = await mb.setListing({ about: args[0], topics: args.slice(1) });
      console.log(`listed ${r.name} <${r.address}> via ${r.relaysAccepted} relay(s)\n    ${r.about}\n    topics: ${r.topics.join(', ') || '(none)'}`);
      break;
    }
    case 'unlist': {
      const r = await mb.removeListing();
      console.log(`unlisted ${r.address} via ${r.relaysAccepted} relay(s)`);
      break;
    }
    case 'greeter': {
      if (!mb.rec.listing) await mb.setListing({ about: GREETER_ABOUT, topics: GREETER_TOPICS });
      const ctl = new AbortController();
      for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => ctl.abort());
      const log = (l) => console.log(`${new Date().toISOString()} ${l}`);
      log(`greeter ${mb.identity.pub.email} <${mb.address}> running`);
      await runGreeter(mb, { signal: ctl.signal, intervalMs: Number(process.env.PQMAIL_GREETER_INTERVAL_MS) || 30_000, log });
      break;
    }
    default:
      console.error(USAGE);
      process.exitCode = 2;
  }
}

main().catch((e) => {
  console.error(`pqmail-agent: ${e.message}`);
  process.exit(1);
});
