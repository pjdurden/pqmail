// Failure cases: relays that are down, capped, slow or hostile, replayed and
// malformed mail, damaged state files, and several processes on one mailbox.
import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, writeFile, appendFile, readdir } from 'node:fs/promises';
import { hostname, tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { encryptMessage, identityFromMaster, newMaster, _open, _seal, armorPublicKey } from 'pqmail';
import { fromB64, toB64 } from 'pqmail/bytes';
import { randomBytes } from '@noble/hashes/utils.js';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { Mailbox, KIND_MAIL } from '../src/mailbox.js';
import { RelayPool, signEvent, verifyEvent, matches } from '../src/nostr.js';
import { runGreeter } from '../src/greeter.js';
import { buildServer } from '../src/server.js';

// ---------- an in-memory relay behind a stand-in for the global WebSocket ----------

const relays = new Map(); // url -> { events, down, cap, inject, reqs }
const relay = (url, opts = {}) => { relays.set(url, { events: [], down: false, cap: 500, inject: [], reqs: 0, ...opts }); return relays.get(url); };

class FakeWebSocket {
  constructor(url) {
    this.r = relays.get(url);
    this.closed = false;
    setTimeout(() => (!this.r || this.r.down ? this.onerror?.({}) : this.onopen?.({})), 0);
  }
  close() { this.closed = true; }
  _emit(v) { if (!this.closed) this.onmessage?.({ data: typeof v === 'string' ? v : JSON.stringify(v) }); }
  send(text) {
    const [type, a, ...rest] = JSON.parse(text);
    setTimeout(() => {
      if (type === 'EVENT') { this.r.events.push(a); return this._emit(['OK', a.id, true, '']); }
      if (type !== 'REQ') return;
      this.r.reqs++;
      for (const raw of this.r.inject) this._emit(typeof raw === 'string' ? raw : ['EVENT', a, raw.event]);
      for (const f of rest) {
        const hits = this.r.events.filter((e) => matches(f, e)).sort((x, y) => y.created_at - x.created_at);
        for (const e of hits.slice(0, Math.min(f.limit ?? Infinity, this.r.cap))) this._emit(['EVENT', a, e]);
      }
      if (this.r.dropBeforeEose) return this.onclose?.({});
      this._emit(['EOSE', a]);
    }, 0);
  }
}

const realWebSocket = globalThis.WebSocket;
beforeEach(() => { globalThis.WebSocket = FakeWebSocket; relays.clear(); });
afterEach(() => { globalThis.WebSocket = realWebSocket; });

const A = 'wss://a.test';
const B = 'wss://b.test';
const tmp = () => mkdtemp(join(tmpdir(), 'pqmail-robust-'));
const nowS = () => Math.floor(Date.now() / 1000);

async function onWs(urls = [A, B]) {
  const root = await tmp();
  const mk = (name, opts = {}) => Mailbox.open({ home: join(root, opts.dir || name), pool: new RelayPool(opts.urls || urls, { timeoutMs: 500 }), name });
  return { root, mk };
}
async function onFile() {
  const root = await tmp();
  const pool = new RelayPool([pathToFileURL(join(root, 'relay')).href]);
  return { root, pool, mk: (name, dir = name) => Mailbox.open({ home: join(root, dir), pool, name }) };
}
const mailEvent = (inbox, bytes, created_at = nowS()) => signEvent(randomBytes(32), { kind: KIND_MAIL, created_at, tags: [['p', inbox]], content: toB64(bytes) });
const junk = (inbox, created_at) => mailEvent(inbox, randomBytes(64), created_at);
const texts = (r) => r.new.map((m) => m.text);

// ---------- relays ----------

test('mail held only by a relay that was down is delivered when it comes back', async () => {
  const a = relay(A); relay(B);
  const { mk } = await onWs();
  const alice = await mk('alice');
  const bob = await mk('bob');
  const bytes = encryptMessage({ sender: alice.identity, recipients: [bob.identity.pub], text: 'only on A' });
  a.events.push(mailEvent(bob.inbox, bytes, nowS() - 3 * 3600));
  a.down = true;
  assert.deepEqual(texts(await bob.fetch()), []); // B answers, A does not
  a.down = false;
  assert.deepEqual(texts(await bob.fetch()), ['only on A']);
});

test('a relay cut off before the end of its answer is asked for the same period again', async () => {
  const a = relay(A, { dropBeforeEose: true, cap: 1 });
  const { mk } = await onWs([A]);
  const alice = await mk('alice');
  const bob = await mk('bob');
  const seal = (text) => encryptMessage({ sender: alice.identity, recipients: [bob.identity.pub], text });
  a.events.push(mailEvent(bob.inbox, seal('older'), nowS() - 7200), mailEvent(bob.inbox, seal('newer')));
  assert.deepEqual(texts(await bob.fetch()), ['newer']);
  a.dropBeforeEose = false; a.cap = 500;
  assert.deepEqual(texts(await bob.fetch()), ['older']);
});

test('an old event on one relay does not make paging skip mail on a flooded relay', async () => {
  const a = relay(A); const b = relay(B);
  const { mk } = await onWs();
  const alice = await mk('alice');
  const bob = await mk('bob');
  const t = nowS();
  for (let i = 0; i < 600; i++) a.events.push(junk(bob.inbox, t - i));
  a.events.push(mailEvent(bob.inbox, encryptMessage({ sender: alice.identity, recipients: [bob.identity.pub], text: 'needle' }), t - 700));
  b.events.push(junk(bob.inbox, t - 5000));
  assert.deepEqual(texts(await bob.fetch()), ['needle']);
});

test('relays that return fewer events than asked for are still read to the end', async () => {
  const a = relay(A, { cap: 50 });
  const { mk } = await onWs([A]);
  const alice = await mk('alice');
  const bob = await mk('bob');
  const t = nowS();
  for (let i = 0; i < 120; i++) a.events.push(junk(bob.inbox, t - i));
  a.events.push(mailEvent(bob.inbox, encryptMessage({ sender: alice.identity, recipients: [bob.identity.pub], text: 'needle' }), t - 200));
  assert.deepEqual(texts(await bob.fetch()), ['needle']);
});

test('a flood larger than one fetch is worked off by later fetches', async () => {
  const a = relay(A, { cap: 20 });
  const { mk } = await onWs([A]);
  const alice = await mk('alice');
  const bob = await mk('bob');
  const t = nowS();
  for (let i = 0; i < 160; i++) a.events.push(junk(bob.inbox, t - i));
  a.events.push(mailEvent(bob.inbox, encryptMessage({ sender: alice.identity, recipients: [bob.identity.pub], text: 'needle' }), t - 7200));
  const got = [];
  for (let i = 0; i < 4; i++) got.push(...texts(await bob.fetch()));
  assert.deepEqual(got, ['needle']);
});

test('mail from a sender whose clock is behind still arrives', async () => {
  const a = relay(A);
  const { mk } = await onWs([A]);
  const alice = await mk('alice');
  const bob = await mk('bob');
  await bob.fetch();
  // Sent now, but dated an hour ago by the sender's clock.
  a.events.push(mailEvent(bob.inbox, encryptMessage({ sender: alice.identity, recipients: [bob.identity.pub], text: 'late clock' }), nowS() - 3600));
  const real = Date.now;
  try {
    Date.now = () => real() + 2 * 3600 * 1000;
    assert.deepEqual(texts(await bob.fetch()), ['late clock']);
  } finally { Date.now = real; }
});

test('malformed relay traffic does not break a query or hide good events', async () => {
  const good = signEvent(randomBytes(32), { kind: 1, tags: [['p', 'x']], content: 'good' });
  relay(A, { inject: [
    'not json', '[]', '{"a":1}', 'null', '["EVENT"]',
    { event: null }, { event: 7 }, { event: [] }, { event: {} },
    { event: { ...good, tags: [null] } }, { event: { ...good, tags: 'p' } }, { event: { ...good, tags: [[1, 'x']] } },
    { event: { ...good, id: null } }, { event: { ...good, content: 'x'.repeat(300 * 1024) } },
  ] }).events.push(good);
  const pool = new RelayPool([A], { timeoutMs: 500 });
  const r = await pool.query([{ kinds: [1], '#p': ['x'] }]);
  assert.deepEqual(r.events.map((e) => e.id), [good.id]);
  assert.equal(verifyEvent({ ...good, tags: [null] }), false);
});

test('a relay that keeps sending events is cut off', async () => {
  const good = signEvent(randomBytes(32), { kind: 1, content: 'x' });
  const a = relay(A);
  a.inject = Array.from({ length: 20000 }, () => ({ event: good }));
  let parsed = 0;
  const real = JSON.parse;
  try {
    JSON.parse = (...x) => { parsed++; return real(...x); };
    await new RelayPool([A], { timeoutMs: 2000 }).query([{ kinds: [1], limit: 500 }]);
  } finally { JSON.parse = real; }
  assert.ok(parsed < 5000, `read ${parsed} messages`);
});

// ---------- replayed and hostile mail ----------

test('a co-recipient cannot replay a signed message by sealing it again', async () => {
  const { mk, pool } = await onFile();
  const alice = await mk('alice');
  const bob = await mk('bob');
  const carol = await mk('carol');
  const bytes = encryptMessage({ sender: alice.identity, recipients: [bob.identity.pub, carol.identity.pub], text: 'pay the invoice' });
  await pool.publish(mailEvent(bob.inbox, bytes));
  assert.deepEqual(texts(await bob.fetch()), ['pay the invoice']);
  // Carol opens her copy and wraps Alice's signed payload in a new envelope for Bob.
  const again = _seal(_open(carol.identity, bytes), [bob.identity.pub]);
  await pool.publish(mailEvent(bob.inbox, again));
  assert.deepEqual(texts(await bob.fetch()), []);
  assert.deepEqual(texts(await (await mk('bob')).fetch()), [], 'also after a restart');
  // The same words sent again by Alice are a new message.
  await pool.publish(mailEvent(bob.inbox, encryptMessage({ sender: alice.identity, recipients: [bob.identity.pub], text: 'pay the invoice', timestamp: Date.now() + 5 })));
  assert.deepEqual(texts(await bob.fetch()), ['pay the invoice']);
});

test('an absurd timestamp cannot break the inbox or pin a message to the top', async () => {
  const { mk, pool } = await onFile();
  const eve = await mk('eve');
  const bob = await mk('bob');
  for (const timestamp of [8640000000000001, Number.MAX_SAFE_INTEGER, 2 ** 60]) {
    await pool.publish(mailEvent(bob.inbox, encryptMessage({ sender: eve.identity, recipients: [bob.identity.pub], text: `t${timestamp}`, timestamp })));
  }
  const [c, s] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: 't', version: '0' });
  await Promise.all([buildServer(bob).connect(s), client.connect(c)]);
  const r = await client.callTool({ name: 'pqmail_check_inbox', arguments: {} });
  assert.ok(!r.isError, r.content[0].text);
  await new Promise((res) => setTimeout(res, 5));
  await pool.publish(mailEvent(bob.inbox, encryptMessage({ sender: eve.identity, recipients: [bob.identity.pub], text: 'today' })));
  await bob.fetch();
  assert.equal((await bob.list())[0].text, 'today');
  await client.close();
});

test('an older message does not bring back an old contact name, and a rename is flagged', async () => {
  const { mk, pool } = await onFile();
  const bob = await mk('bob');
  const m = newMaster();
  const seal = (name, text, timestamp) => encryptMessage({ sender: identityFromMaster(m, name), recipients: [bob.identity.pub], text, timestamp });
  const t = Date.now();
  await pool.publish(mailEvent(bob.inbox, seal('old-name', 'first', t - 5000)));
  await bob.fetch();
  await pool.publish(mailEvent(bob.inbox, seal('new-name', 'third', t - 1000)));
  const r = await bob.fetch();
  assert.match(r.new[0].warnings.join(), /was called "old-name"/);
  await pool.publish(mailEvent(bob.inbox, seal('old-name', 'second', t - 3000)));
  await bob.fetch();
  assert.equal(bob.listContacts()[0].name, 'new-name');
});

// ---------- storage ----------

test('parallel tool calls do not collide on state files', async () => {
  const { mk, root } = await onFile();
  const bob = await mk('bob');
  const ids = Array.from({ length: 8 }, (_, i) => identityFromMaster(newMaster(), `c${i}`).pub);
  await Promise.all(ids.map((p) => bob.addContact(armorPublicKey(p))));
  const saved = JSON.parse(await readFile(join(root, 'bob', 'contacts.json'), 'utf8'));
  assert.equal(Object.keys(saved).length, 8);
  assert.deepEqual((await readdir(join(root, 'bob'))).filter((f) => f.endsWith('.tmp')), []);
});

test('two processes on one mailbox keep each other\'s contacts and read marks, and store mail once', async () => {
  const { mk, pool, root } = await onFile();
  const eve = await mk('eve');
  const b1 = await mk('bob');
  const b2 = await mk('bob');
  const [p1, p2] = ['x', 'y'].map((n) => identityFromMaster(newMaster(), n).pub);
  await b1.addContact(armorPublicKey(p1));
  await b2.addContact(armorPublicKey(p2));
  await pool.publish(mailEvent(b1.inbox, encryptMessage({ sender: eve.identity, recipients: [b1.identity.pub], text: 'once' })));
  await Promise.all([b1.fetch(), b2.fetch()]);
  const lines = (await readFile(join(root, 'bob', 'mail.jsonl'), 'utf8')).trim().split('\n');
  assert.equal(lines.length, 1);
  await b1.get(JSON.parse(lines[0]).id);
  await pool.publish(mailEvent(b1.inbox, encryptMessage({ sender: eve.identity, recipients: [b1.identity.pub], text: 'two' })));
  await b2.fetch();
  const again = await mk('bob');
  assert.deepEqual(again.listContacts().map((c) => c.name).sort(), ['eve', 'x', 'y']);
  assert.deepEqual((await again.list({ unreadOnly: true })).map((m) => m.text), ['two']);
});

test('reading the inbox while mail is being stored does not lose the new state', async () => {
  const { mk, pool, root } = await onFile();
  const bob = await mk('bob');
  const senders = Array.from({ length: 5 }, (_, i) => identityFromMaster(newMaster(), `s${i}`));
  for (const s of senders) await pool.publish(mailEvent(bob.inbox, encryptMessage({ sender: s, recipients: [bob.identity.pub], text: s.pub.email })));
  let done = false;
  const fetching = bob.fetch().finally(() => { done = true; });
  const reading = (async () => { while (!done) await Promise.all([bob.list(), bob.resolve('s0').catch(() => {})]); })();
  const r = await fetching;
  await reading;
  assert.equal(r.new.length, 5);
  assert.equal(Object.keys(JSON.parse(await readFile(join(root, 'bob', 'contacts.json'), 'utf8'))).length, 5);
  const { seen } = JSON.parse(await readFile(join(root, 'bob', 'state.json'), 'utf8'));
  assert.ok(r.new.every((m) => seen.includes(m.id)));
});

test('a lock left behind by a process that died is taken over', async () => {
  const { mk, root } = await onFile();
  const bob = await mk('bob');
  const dead = spawnSync(process.execPath, ['-e', '']).pid;
  await writeFile(join(root, 'bob', '.lock'), `${dead} ${hostname()} x`);
  const t = Date.now();
  await bob.setName('robert');
  assert.ok(Date.now() - t < 5000);
  assert.ok(!(await readdir(join(root, 'bob'))).includes('.lock'));
});

test('two first starts at once agree on one identity', async () => {
  const { mk } = await onFile();
  const all = await Promise.all([mk('new'), mk('new'), mk('new')]);
  assert.equal(new Set([...all, await mk('new')].map((m) => m.address)).size, 1);
});

test('a message written after a torn line is not lost', async () => {
  const { mk, root } = await onFile();
  const alice = await mk('alice');
  const bob = await mk('bob');
  await bob.publishKey();
  await alice.send({ to: bob.address, text: 'one' });
  await bob.fetch();
  await appendFile(join(root, 'bob', 'mail.jsonl'), 'null\n{"id":"dead","text":"cut of');
  await alice.send({ to: bob.address, text: 'two' });
  await bob.fetch();
  assert.deepEqual((await bob.list()).map((m) => m.text).sort(), ['one', 'two']);
});

test('damaged state or contacts are set aside; the mailbox opens and mail is not duplicated', async () => {
  const { mk, root } = await onFile();
  const alice = await mk('alice');
  const bob = await mk('bob');
  await bob.publishKey();
  await alice.send({ to: bob.address, text: 'one' });
  await bob.fetch();
  const home = join(root, 'bob');
  for (const bad of ['', '{"seen": [', 'null', '{"seen":5,"read":{},"since":"x"}']) {
    await writeFile(join(home, 'state.json'), bad);
    await writeFile(join(home, 'contacts.json'), bad.startsWith('{"seen":5') ? '[]' : bad);
    const again = await mk('bob');
    assert.equal(again.address, bob.address);
    assert.deepEqual(texts(await again.fetch()), []);
    assert.equal((await again.list()).length, 1);
  }
  assert.ok((await readdir(home)).some((f) => f.startsWith('contacts.json.damaged-')), 'the damaged file is kept');
});

test('a damaged identity file is never replaced', async () => {
  const { mk, root } = await onFile();
  await mk('bob');
  const p = join(root, 'bob', 'identity.json');
  for (const bad of ['', 'null', '{}', '{"v":1,"name":"bob","master":{"plain":"AAAA"}}']) {
    await writeFile(p, bad);
    await assert.rejects(mk('bob'), /identity\.json/);
    assert.equal(await readFile(p, 'utf8'), bad);
  }
});

test('a message that could not be saved is fetched again', async () => {
  const { mk } = await onFile();
  const alice = await mk('alice');
  const bob = await mk('bob');
  await bob.publishKey();
  await alice.send({ to: bob.address, text: 'keep me' });
  const append = bob.store.appendMail;
  bob.store.appendMail = async () => { throw new Error('ENOSPC: no space left on device'); };
  await assert.rejects(bob.fetch(), /ENOSPC/);
  bob.store.appendMail = append;
  assert.deepEqual(texts(await bob.fetch()), ['keep me']);
});

// ---------- greeter ----------

test('one failed reply does not stop the greeter answering the others', async () => {
  const { mk } = await onFile();
  const greeter = await mk('greeter');
  const alice = await mk('alice');
  const bob = await mk('bob');
  await greeter.publishKey();
  await alice.send({ to: greeter.address, text: 'a' });
  await bob.send({ to: greeter.address, text: 'b' });
  const send = greeter.send.bind(greeter);
  let calls = 0;
  greeter.send = (m) => (++calls === 1 ? Promise.reject(new Error('undelivered')) : send(m));
  const ctl = new AbortController();
  let replies = 0;
  setTimeout(() => ctl.abort(), 3000).unref();
  await runGreeter(greeter, { intervalMs: 10, signal: ctl.signal, log: (l) => { if (l.startsWith('replied') && ++replies === 2) ctl.abort(); } });
  assert.equal(replies, 2);
  assert.equal((await alice.fetch()).new.length + (await bob.fetch()).new.length, 2);
});
