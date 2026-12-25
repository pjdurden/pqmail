// Edge cases and invalid input shared with the Python implementation.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import * as P from '../src/index.js';
import { concat, fromB64, toB64, utf8, Writer } from '../src/bytes.js';

for (const file of ['v1-cases.json', 'v1-cases-python.json']) {
  const v = JSON.parse(await readFile(new URL(`../../../vectors/${file}`, import.meta.url), 'utf8'));
  const ids = Object.fromEntries(Object.entries(v.masters).map(([n, m]) => [n, P.identityFromMaster(fromB64(m), `${n}@example.com`)]));

  const bytesOf = (c) => {
    if (c.message !== undefined) return fromB64(c.message);
    let b = fromB64(v.messages.find((x) => x.name === c.base).message);
    for (const [at, value] of Object.entries(c.set || {})) b[at] = value;
    if (c.length !== undefined) b = b.subarray(0, c.length);
    return c.append ? concat(b, fromB64(c.append)) : b;
  };

  for (const c of v.messages) {
    test(`${file} message: ${c.name}`, () => {
      const run = () => P.decryptMessage({ identity: ids[c.as], bytes: bytesOf(c) });
      if (c.expect.error) return assert.throws(run, { name: 'Error', code: c.expect.error });
      const m = run();
      assert.equal(toB64(utf8(m.text)), c.expect.textUtf8);
      assert.equal(m.timestamp, c.expect.timestamp);
      assert.equal(m.senderFingerprint, P.fingerprint(ids[c.expect.from].pub));
    });
  }

  for (const c of v.keys || []) {
    test(`${file} key: ${c.name}`, () => {
      const label = c.label !== undefined && fromB64(c.label);
      const run = () => P.decodeBundle(label ? new Writer().u8(1).u16(label.length).bytes(label).bytes(fromB64(v.keyMaterial)).done() : fromB64(c.bundle));
      if (c.expect.error) return assert.throws(run, { code: c.expect.error });
      const pub = run();
      assert.equal(pub.email, c.expect.email);
      assert.equal(P.fingerprint(pub), c.expect.fingerprint);
    });
  }

  for (const c of v.armor || []) {
    test(`${file} armor: ${c.name}`, () => {
      assert.deepEqual(P.findBlocks(c.text).map((b) => ({ type: b.type, data: toB64(b.bytes) })), c.blocks);
    });
  }

  for (const c of v.vault || []) {
    test(`${file} vault: ${c.name}`, async () => {
      const run = P.openMaster(c.record, c.passphrase);
      if (c.expect.error) return assert.rejects(run, { code: c.expect.error });
      assert.equal(toB64(await run), c.expect.master);
    });
  }
}
