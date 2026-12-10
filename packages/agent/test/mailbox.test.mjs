import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { decryptMessage, identityFromMaster, newMaster, encryptMessage } from 'pqmail';
import { fromB64, toB64 } from 'pqmail/bytes';
import { randomBytes } from '@noble/hashes/utils.js';
import { Mailbox, makeDirectoryEvent, openDirectoryEvent, addressOf, parseText, composeText, KIND_MAIL, inboxId } from '../src/mailbox.js';
import { RelayPool, signEvent, verifyEvent } from '../src/nostr.js';

async function setup() {
  const root = await mkdtemp(join(tmpdir(), 'pqmail-agent-'));
  const relayUrl = pathToFileURL(join(root, 'relay')).href;
  const pool = new RelayPool([relayUrl]);
  const mk = (name, extra = {}) => Mailbox.open({ home: join(root, name), pool, name, ...extra });
  return { root, pool, relayUrl, mk };
}

test('nostr events sign and verify; tampering is detected', () => {
  const e = signEvent(randomBytes(32), { kind: 1, tags: [['p', 'x']], content: 'hi' });
  assert.ok(verifyEvent(e));
  assert.ok(!verifyEvent({ ...e, content: 'bye' }));
  assert.ok(!verifyEvent({ ...e, tags: [] }));
});

test('directory record verifies, and rejects a wrong address or swapped Nostr key', () => {
  const id = identityFromMaster(newMaster(), 'alice');
  const sk = randomBytes(32);
  const ev = makeDirectoryEvent(id, sk);
  const addr = addressOf(id.pub);
  assert.equal(openDirectoryEvent(ev, addr).pub.email, 'alice');
  assert.equal(openDirectoryEvent(ev, '0'.repeat(32)), null);
  // Someone copies Alice's record under their own Nostr key with a new label: signature no longer covers it.
  const rec = JSON.parse(ev.content);
  const forged = signEvent(randomBytes(32), { kind: ev.kind, tags: ev.tags, content: JSON.stringify(rec) });
  assert.equal(openDirectoryEvent(forged, addr), null);
});

test('subject headers round-trip and plain text is untouched', () => {
  const t = composeText({ subject: 'Hello\nthere', inReplyTo: 'abc', text: 'Body\n\nmore' });
  assert.deepEqual(parseText(t), { subject: 'Hello there', inReplyTo: 'abc', text: 'Body\n\nmore' });
  assert.deepEqual(parseText('just text'), { subject: '', inReplyTo: '', text: 'just text' });
});

test('alice looks bob up by address, sends; bob receives once, verified sender', async () => {
  const { mk } = await setup();
  const alice = await mk('alice');
  const bob = await mk('bob');
  await bob.publishKey();

  const sent = await alice.send({ to: bob.address, subject: 'Hi', text: 'Post-quantum hello' });
  assert.equal(sent.to[0].address, bob.address);

  const r1 = await bob.fetch();
  assert.equal(r1.new.length, 1);
  const m = r1.new[0];
  assert.equal(m.id, sent.id);
  assert.equal(m.subject, 'Hi');
  assert.equal(m.text, 'Post-quantum hello');
  assert.equal(m.from.address, alice.address);
  assert.equal(m.from.known, false);
  assert.equal(bob.listContacts()[0].address, alice.address); // sender auto-added

  assert.equal((await bob.fetch()).new.length, 0); // no duplicates
  const inbox = await bob.list();
  assert.equal(inbox.length, 1);
  assert.ok(inbox[0].unread);
  await bob.get(sent.id.slice(0, 6));
  assert.ok(!(await bob.list({ unreadOnly: true })).length);

  // Reply by name, now that alice is a contact.
  const reply = await bob.send({ to: 'alice', text: 'got it', inReplyTo: sent.id });
  const r2 = await alice.fetch();
  assert.equal(r2.new[0].id, reply.id);
  assert.equal(r2.new[0].inReplyTo, sent.id);
  assert.equal((await alice.list({ folder: 'sent' }))[0].id, sent.id);
});

test('state survives reopening; a passphrase-sealed mailbox needs the passphrase', async () => {
  const { mk } = await setup();
  const a = await mk('carol', { passphrase: 'correct horse' });
  const again = await mk('carol', { passphrase: 'correct horse' });
  assert.equal(again.address, a.address);
  await assert.rejects(mk('carol'), /PQMAIL_PASSPHRASE/);
  await assert.rejects(mk('carol', { passphrase: 'wrong' }), /Wrong passphrase/);
});

test('the inbox ignores replays, forged signatures and messages for others', async () => {
  const { mk, pool } = await setup();
  const alice = await mk('alice');
  const bob = await mk('bob');
  const eve = await mk('eve');
  await bob.publishKey();
  await alice.publishKey();

  await alice.send({ to: bob.address, text: 'one' });
  // Replay the same ciphertext in a new event.
  const { events } = await pool.query([{ kinds: [KIND_MAIL] }]);
  await pool.publish(signEvent(randomBytes(32), { kind: KIND_MAIL, tags: events[0].tags, content: events[0].content }));
  // Eve sends to bob's inbox a message encrypted only to herself.
  const own = encryptMessage({ sender: eve.identity, recipients: [], text: 'x' });
  await pool.publish(signEvent(randomBytes(32), { kind: KIND_MAIL, tags: [['p', bob.inbox]], content: toB64(own) }));
  // Garbage content.
  await pool.publish(signEvent(randomBytes(32), { kind: KIND_MAIL, tags: [['p', bob.inbox]], content: '!!!' }));

  const r = await bob.fetch();
  assert.equal(r.new.length, 1);
  assert.equal(r.new[0].text, 'one');
  assert.equal(r.rejected, 2);
});

test('a name clash with an existing contact is flagged', async () => {
  const { mk } = await setup();
  const bob = await mk('bob');
  const alice = await mk('alice');
  const fake = await mk('fake', { name: 'alice' });
  await bob.publishKey();
  await alice.send({ to: bob.address, text: 'real' });
  await bob.fetch();
  await fake.send({ to: bob.address, text: 'impostor' });
  const r = await bob.fetch();
  assert.match(r.new[0].warnings[0], /different keys/);
  await assert.rejects(bob.send({ to: 'alice', text: '?' }), /Several contacts/);
});

test('messages stay readable by the plain pqmail library (Gmail extension format)', async () => {
  const { mk, pool } = await setup();
  const alice = await mk('alice');
  const bob = await mk('bob');
  await bob.publishKey();
  await alice.send({ to: bob.address, text: 'interop' });
  const { events } = await pool.query([{ kinds: [KIND_MAIL], '#p': [inboxId(bob.identity.pub)] }]);
  const m = decryptMessage({ identity: bob.identity, bytes: fromB64(events[0].content) });
  assert.equal(m.text, 'interop');
});

test('lookup of an unpublished address fails cleanly', async () => {
  const { mk } = await setup();
  const a = await mk('a');
  await assert.rejects(a.send({ to: 'ab'.repeat(16), text: 'x' }), /No valid key/);
  await assert.rejects(a.send({ to: 'nobody', text: 'x' }), /Unknown recipient/);
});

test('a flood of newer junk does not hide older real mail', async () => {
  const { mk, pool } = await setup();
  const alice = await mk('alice');
  const bob = await mk('bob');
  await bob.publishKey();
  const now = Math.floor(Date.now() / 1000);
  const real = encryptMessage({ sender: alice.identity, recipients: [bob.identity.pub], text: 'needle' });
  await pool.publish(signEvent(randomBytes(32), { kind: KIND_MAIL, created_at: now - 120, tags: [['p', bob.inbox]], content: toB64(real) }));
  for (let i = 0; i < 700; i++) {
    await pool.publish(signEvent(randomBytes(32), { kind: KIND_MAIL, created_at: now - (i % 60), tags: [['p', bob.inbox]], content: toB64(randomBytes(64)) }));
  }
  const r = await bob.fetch();
  assert.deepEqual(r.new.map((m) => m.text), ['needle']);
  assert.equal(r.rejected, 700);
});
