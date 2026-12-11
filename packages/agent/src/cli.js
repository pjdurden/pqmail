#!/usr/bin/env node
// pqmail-agent: MCP server (default) plus a few commands for people and scripts.
import { serve, openFromEnv, VERSION } from './server.js';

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
  if (['whoami', 'send', 'inbox'].includes(cmd)) await mb.publishKeyIfStale();
  switch (cmd) {
    case 'whoami': {
      const w = mb.whoami();
      console.log(`name:        ${w.name}\naddress:     ${w.address}\nfingerprint: ${w.fingerprint}\nhome:        ${w.home}\nrelays:      ${w.relays.join(', ')}\npublished:   ${mb.state.keyPublished ? new Date(mb.state.keyPublished).toISOString().slice(0, 16) : 'no (relays unreachable; run publish)'}\n\n${w.publicKey}`);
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
    default:
      console.error(USAGE);
      process.exitCode = 2;
  }
}

main().catch((e) => {
  console.error(`pqmail-agent: ${e.message}`);
  process.exit(1);
});
