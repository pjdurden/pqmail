// Count PQMail users: distinct mailbox addresses that published a key record on the
// default relays, minus the maintainer's own (exclude.txt). An address is one mailbox,
// not one person, and automated installs count too.
//
// Usage: node count.mjs [previous.json]   prints the new JSON
// Addresses in the previous file are kept, so the total does not fall when a relay is
// down or drops old records.
import { readFileSync } from 'node:fs';

const RELAYS = ['wss://relay.damus.io', 'wss://nos.lol', 'wss://relay.primal.net', 'wss://nostr.mom', 'wss://relay.snort.social'];
const ADDRESS = /^[0-9a-f]{32}$/;
const own = new Set(readFileSync(new URL('exclude.txt', import.meta.url), 'utf8').split('\n').map((s) => s.trim()));

function query(url) {
  return new Promise((resolve) => {
    const found = [];
    let ws;
    const finish = (ok) => { clearTimeout(timer); try { ws?.close(); } catch {} resolve({ ok, found }); };
    const timer = setTimeout(() => finish(false), 20000);
    try { ws = new WebSocket(url); } catch { finish(false); return; }
    ws.onopen = () => ws.send(JSON.stringify(['REQ', 'c', { kinds: [30078], '#d': ['pqmail/v1/key'], limit: 5000 }]));
    ws.onerror = () => finish(false);
    ws.onclose = () => finish(false);
    ws.onmessage = (m) => {
      let d; try { d = JSON.parse(m.data); } catch { return; }
      if (d[0] === 'EOSE') finish(true);
      else if (d[0] === 'EVENT') {
        const f = (d[2]?.tags || []).find((t) => t[0] === 'f')?.[1];
        if (ADDRESS.test(f || '')) found.push(f);
      }
    };
  });
}

const previous = process.argv[2] ? JSON.parse(readFileSync(process.argv[2], 'utf8')) : { addresses: [] };
const results = await Promise.all(RELAYS.map(query));
if (!results.some((r) => r.ok)) { console.error('No relay answered; keeping the old count.'); process.exit(1); }
const addresses = [...new Set([...previous.addresses, ...results.flatMap((r) => r.found)])].filter((a) => !own.has(a)).sort();
console.log(JSON.stringify({ total: addresses.length, updated: new Date().toISOString().slice(0, 10), addresses }, null, 1));
process.exit(0);
