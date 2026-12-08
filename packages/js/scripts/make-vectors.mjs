// Writes vectors/v1-js.json: fixed keys and a message produced by the JavaScript
// implementation, for the Python implementation (and future ones) to check against.
import { writeFile } from 'node:fs/promises';
import * as P from '../src/index.js';
import { fromB64, toB64 } from '../src/bytes.js';

const masters = {
  alice: 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=',
  bob: '/v38+/r5+Pf29fTz8vHw7+7t7Ovq6ejn5uXk4+Lh4N8=',
};
const alice = P.identityFromMaster(fromB64(masters.alice), 'alice@example.com');
const bob = P.identityFromMaster(fromB64(masters.bob), 'bob@example.com');
const text = 'Hello Bob, this is a test vector.\nÜnïcödé ✓ 🔐';
const timestamp = 1796760000000;
const passphrase = 'correct horse battery staple';

const out = {
  format: 1,
  producedBy: 'pqmail (JavaScript)',
  identities: Object.fromEntries([['alice', alice], ['bob', bob]].map(([name, id]) => [name, {
    master: masters[name], email: id.pub.email,
    publicKey: toB64(P.encodeBundle(id.pub)), fingerprint: P.fingerprint(id.pub),
    armoredPublicKey: P.armorPublicKey(id.pub),
  }])),
  message: {
    from: 'alice', to: ['bob'], text, timestamp,
    armored: P.armorMessage(P.encryptMessage({ sender: alice, recipients: [bob.pub], text, timestamp })),
  },
  vault: { passphrase, master: masters.alice, record: await P.sealMaster(fromB64(masters.alice), passphrase) },
};
const path = new URL('../../../vectors/v1-js.json', import.meta.url);
await writeFile(path, JSON.stringify(out, null, 2) + '\n');
console.log('wrote', path.pathname);
