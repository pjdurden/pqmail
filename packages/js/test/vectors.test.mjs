// Cross-implementation checks against the committed test vectors.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import * as P from '../src/index.js';
import { fromB64, toB64 } from '../src/bytes.js';

const load = async (name) => JSON.parse(await readFile(new URL(`../../../vectors/${name}`, import.meta.url), 'utf8'));

for (const file of ['v1-js.json', 'v1-python.json']) {
  test(`${file}: keys, message and vault`, async () => {
    const v = await load(file);
    const ids = {};
    for (const [name, i] of Object.entries(v.identities)) {
      ids[name] = P.identityFromMaster(fromB64(i.master), i.email);
      assert.equal(toB64(P.encodeBundle(ids[name].pub)), i.publicKey, `${name} public key`);
      assert.equal(P.fingerprint(ids[name].pub), i.fingerprint);
      assert.equal(P.fingerprint(P.decodeBundle(P.findBlocks(i.armoredPublicKey)[0].bytes)), i.fingerprint);
    }
    const [block] = P.findBlocks(v.message.armored);
    for (const who of [v.message.from, ...v.message.to]) {
      const out = P.decryptMessage({ identity: ids[who], bytes: block.bytes });
      assert.equal(out.text, v.message.text);
      assert.equal(out.timestamp, v.message.timestamp);
      assert.equal(out.senderFingerprint, v.identities[v.message.from].fingerprint);
    }
    assert.equal(toB64(await P.openMaster(v.vault.record, v.vault.passphrase)), v.vault.master);
  });
}
