import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as F from '../src/index.js';
const { sealMaster, openMaster } = F;

const mk = (email) => F.identityFromMaster(F.newMaster(), email);
const alice = mk('Alice@Gmail.com'), bob = mk('bob@gmail.com'), carol = mk('carol@gmail.com');
const code = (fn) => { try { fn(); } catch (e) { return e.code; } return 'no error'; };

test('identity is deterministic from the master secret', () => {
  const m = F.newMaster();
  assert.equal(F.fingerprint(F.identityFromMaster(m, 'a@b.c').pub), F.fingerprint(F.identityFromMaster(m, 'x@y.z').pub));
  assert.notEqual(F.fingerprint(alice.pub), F.fingerprint(bob.pub));
  assert.match(F.fingerprint(alice.pub), /^([0-9A-F]{4} ){7}[0-9A-F]{4}$/);
  assert.equal(alice.pub.email, 'alice@gmail.com');
});

test('public key block round-trips', () => {
  const blocks = F.findBlocks('hi\n' + F.armorPublicKey(alice.pub) + '\nbye');
  assert.equal(blocks.length, 1);
  assert.equal(blocks[0].type, 'key');
  const pub = F.decodeBundle(blocks[0].bytes);
  assert.equal(pub.email, 'alice@gmail.com');
  assert.equal(F.fingerprint(pub), F.fingerprint(alice.pub));
  assert.equal(code(() => F.decodeBundle(blocks[0].bytes.subarray(0, 500))), 'badkey');
});

test('recipient and sender can both decrypt; outsider cannot', () => {
  const text = 'Meet at noon. Ünïcödé ✓ 🔐\nline two';
  const bytes = F.encryptMessage({ sender: alice, recipients: [bob.pub], text, timestamp: 1234567890123 });
  for (const who of [alice, bob]) {
    const out = F.decryptMessage({ identity: who, bytes });
    assert.equal(out.text, text);
    assert.equal(out.timestamp, 1234567890123);
    assert.equal(out.sender.email, 'alice@gmail.com');
    assert.equal(out.senderFingerprint, F.fingerprint(alice.pub));
  }
  assert.equal(code(() => F.decryptMessage({ identity: carol, bytes })), 'notforyou');
});

test('multiple recipients, duplicates collapsed', () => {
  const bytes = F.encryptMessage({ sender: alice, recipients: [bob.pub, carol.pub, bob.pub, alice.pub], text: 'x' });
  assert.equal(bytes[1], 3);
  assert.equal(F.decryptMessage({ identity: carol, bytes }).text, 'x');
});

test('empty and large bodies', () => {
  assert.equal(F.decryptMessage({ identity: bob, bytes: F.encryptMessage({ sender: alice, recipients: [bob.pub], text: '' }) }).text, '');
  const big = 'abcdefghij'.repeat(20000);
  assert.equal(F.decryptMessage({ identity: bob, bytes: F.encryptMessage({ sender: alice, recipients: [bob.pub], text: big }) }).text, big);
});

test('any bit flip is rejected', () => {
  const bytes = F.encryptMessage({ sender: alice, recipients: [bob.pub], text: 'hello' });
  for (const pos of [1, 5, 12, 1200, 2400, bytes.length - 3400, bytes.length - 1]) {
    const bad = bytes.slice(); bad[pos] ^= 1;
    assert.notEqual(code(() => F.decryptMessage({ identity: bob, bytes: bad })), 'no error', `flip at ${pos}`);
  }
  assert.equal(code(() => F.decryptMessage({ identity: bob, bytes: bytes.subarray(0, 900) })), 'damaged');
  const v2 = bytes.slice(); v2[0] = 2;
  assert.equal(code(() => F.decryptMessage({ identity: bob, bytes: v2 })), 'version');
});

test('armor survives mail-client mangling', () => {
  const bytes = F.encryptMessage({ sender: alice, recipients: [bob.pub], text: 'quoted' });
  const armored = F.armorMessage(bytes);
  const quoted = 'On Tue, Alice wrote:\n' + armored.split('\n').map((l) => '> ' + l + '  \r').join('\n') + '\n> thanks';
  const html = armored.split('\n').join('<br>\n<wbr>');
  for (const t of [armored, quoted, html, armored.replace(/\n/g, ' ')]) {
    const blocks = F.findBlocks(t);
    assert.equal(blocks.length, 1);
    assert.equal(F.decryptMessage({ identity: bob, bytes: blocks[0].bytes }).text, 'quoted');
  }
  assert.equal(F.findBlocks(armored + '\n' + F.armorPublicKey(bob.pub) + '\n' + armored).length, 3);
  assert.equal(F.findBlocks('-----BEGIN PQMAIL MESSAGE-----\nabc').length, 0);
  assert.ok(armored.split('\n').every((l) => l.length <= 64));
});

test('a recipient cannot re-send a signed message to someone else', () => {
  // Bob strips the outer layer of Alice's message and re-encrypts her signed payload to Carol.
  const bytes = F.encryptMessage({ sender: alice, recipients: [bob.pub], text: 'for bob only' });
  const forged = F._seal(F._open(bob, bytes), [carol.pub]);
  assert.equal(code(() => F.decryptMessage({ identity: carol, bytes: forged })), 'badsignature');
});

test('signature from a different key is rejected', () => {
  // Mallory claims Alice's public bundle but signs with her own keys.
  const mallory = mk('mallory@x.com');
  const fake = { ...mallory, pub: alice.pub };
  const bytes = F.encryptMessage({ sender: fake, recipients: [bob.pub], text: 'pay me' });
  assert.equal(code(() => F.decryptMessage({ identity: bob, bytes })), 'badsignature');
});

test('vault seals and opens the master secret', async () => {
  const m = F.newMaster();
  const rec = await sealMaster(m, 'correct horse', { m: 256, t: 1, p: 1 });
  assert.deepEqual(await openMaster(JSON.parse(JSON.stringify(rec)), 'correct horse'), m);
  await assert.rejects(openMaster(rec, 'wrong horse'), { code: 'wrongpass' });
  await assert.rejects(openMaster({ ...rec, m: 1e9 }, 'correct horse'));
});
