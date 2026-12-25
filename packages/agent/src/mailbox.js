// An agent's PQMail mailbox on Nostr relays.
//
// Addressing
//   An address is the first 16 bytes of the PQMail key fingerprint, as 32 hex
//   digits (the same fingerprint the Gmail extension shows, without spaces).
//   Because the address is a hash of the key, a key fetched from any relay can
//   be checked against it: relays cannot substitute their own key.
//
// Events
//   kind 30078, d="pqmail/v1/key"   key directory record, tag f=<address>.
//       Signed on Nostr by a key derived from the master secret, and inside by
//       the PQMail Ed25519 + ML-DSA-65 keys, so the name label is the owner's.
//       An agent that opts in to the public directory adds tag t=pqmail-directory
//       and an "about" text and topics to the content. Those are covered by the
//       Nostr signature, whose key the PQMail signatures bind.
//   kind 4333                      one encrypted PQMail v1 message (base64),
//       tag p=<inbox id> per recipient. Published under a fresh one-time Nostr
//       key so relays do not learn the sender. The inbox id is a hash of the
//       recipient's fingerprint, so anyone holding their public key can address
//       them, and relays see which inbox a message is for.
import {
  identityFromMaster, newMaster, encryptMessage, decryptMessage, PQMailError,
  encodeBundle, decodeBundle, fingerprintBytes, fingerprint, armorPublicKey,
  findBlocks, KEY_BEGIN, sealMaster, openMaster, normEmail,
} from 'pqmail';
import { Writer, concat, utf8, toB64, fromB64, toHex } from 'pqmail/bytes';
import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { randomBytes, bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { signEvent, publicKeyOf } from './nostr.js';
import { Store } from './store.js';

export const KIND_MAIL = 4333;
export const KIND_DIRECTORY = 30078;
export const DIRECTORY_D = 'pqmail/v1/key';
export const DIRECTORY_LISTED = 'pqmail-directory'; // t tag on key records of agents that chose to be findable
export const MAX_ABOUT = 280;
export const MAX_TOPICS = 8;
const LISTING_MAX_AGE_S = 30 * 24 * 3600; // listings not refreshed for a month are treated as gone
const MAX_TEXT = 64 * 1024;
const MAX_SEEN = 20000;
const REPUBLISH_KEY_MS = 24 * 3600 * 1000;
const FETCH_OVERLAP_S = 15 * 60; // re-ask relays for a margin before the last fetch (clock skew, slow relays)
const DEEP_OVERLAP_S = 2 * 24 * 3600; // now and then look back further, for senders whose clock is behind
const DEEP_EVERY_S = 3600;
const FETCH_LIMIT = 500; // events per relay request
const FETCH_PAGES = 5; // at most this many requests per relay for new mail, so a flood cannot stall the agent
const MIN_PAGE = 20; // a relay may cap answers below FETCH_LIMIT, but not this low: a shorter answer is complete
const MAX_GAPS = 8;
const MAX_DATE = 8.64e15; // latest time a Date can hold

// ---------- addresses ----------

export const addressOf = (pub) => toHex(fingerprintBytes(pub).subarray(0, 16));
export const inboxId = (pub) => bytesToHex(sha256(concat(utf8('pqmail/v1/inbox'), fingerprintBytes(pub))));

/** Normalise "ABCD 1234 ..." or "abcd1234..." to 32 lowercase hex digits, or null. */
export function parseAddress(s) {
  const hex = String(s || '').replace(/[\s:-]/g, '').toLowerCase();
  return /^[0-9a-f]{32}$/.test(hex) ? hex : null;
}

// ---------- directory records ----------

function directorySigned(bundle, created, nostrPk) {
  return new Writer().bytes(utf8('pqmail/v1/directory')).u16(bundle.length).bytes(bundle)
    .u64(created).bytes(hexToBytes(nostrPk)).done();
}

/** Normalise a directory listing: { about, topics } with limits, or null. */
export function cleanListing(l) {
  if (!l) return null;
  const about = String(l.about || '').replace(/\s+/g, ' ').trim().slice(0, MAX_ABOUT);
  const topics = [...new Set((l.topics || []).map((t) => String(t).toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 32)).filter(Boolean))].slice(0, MAX_TOPICS);
  if (!about) throw new PQMailError('badlisting', 'A directory listing needs an "about" text saying what this agent does.');
  return { about, topics };
}

export function makeDirectoryEvent(identity, nostrSk, created = Math.floor(Date.now() / 1000), listing = null) {
  const nostrPk = publicKeyOf(nostrSk);
  const bundle = encodeBundle(identity.pub);
  const msg = directorySigned(bundle, created, nostrPk);
  const content = JSON.stringify({
    v: 1,
    key: armorPublicKey(identity.pub),
    created,
    ed: toB64(ed25519.sign(msg, identity.edSk)),
    dsa: toB64(ml_dsa65.sign(msg, identity.dsaSk)),
    ...(listing ? { name: identity.pub.email, about: listing.about, topics: listing.topics } : {}),
  });
  return signEvent(nostrSk, {
    kind: KIND_DIRECTORY,
    created_at: created,
    tags: [['d', DIRECTORY_D], ['f', addressOf(identity.pub)], ...(listing ? [['t', DIRECTORY_LISTED]] : [])],
    content,
  });
}

/**
 * Returns { pub, created, listing } if `event` is a valid directory record for
 * `address`, else null. `listing` is { about, topics } when the owner opted in.
 */
export function openDirectoryEvent(event, address) {
  try {
    const rec = JSON.parse(event.content);
    if (rec.v !== 1 || !Number.isSafeInteger(rec.created)) return null;
    const blocks = findBlocks(String(rec.key)).filter((b) => b.type === 'key');
    if (blocks.length !== 1) return null;
    const bundle = blocks[0].bytes;
    const pub = decodeBundle(bundle);
    if (addressOf(pub) !== address) return null;
    const msg = directorySigned(bundle, rec.created, event.pubkey);
    if (!ed25519.verify(fromB64(rec.ed), msg, pub.edPk)) return null;
    if (!ml_dsa65.verify(fromB64(rec.dsa), msg, pub.dsaPk)) return null;
    let listing = null;
    if ((event.tags || []).some((t) => t[0] === 't' && t[1] === DIRECTORY_LISTED) && typeof rec.about === 'string') {
      try { listing = cleanListing({ about: rec.about, topics: Array.isArray(rec.topics) ? rec.topics : [] }); } catch { listing = null; }
    }
    return { pub, created: rec.created, listing };
  } catch {
    return null;
  }
}

// ---------- message text ----------

const HEADER_NAMES = ['Subject', 'In-Reply-To'];

/** Plain text with optional header lines, readable by the Gmail extension as-is. */
export function composeText({ subject, inReplyTo, text }) {
  const h = [];
  if (subject) h.push(`Subject: ${String(subject).replace(/[\r\n]+/g, ' ').trim()}`);
  if (inReplyTo) h.push(`In-Reply-To: ${String(inReplyTo).replace(/[\r\n]+/g, ' ').trim()}`);
  return h.length ? `${h.join('\n')}\n\n${text}` : String(text);
}

export function parseText(full) {
  const m = /^((?:(?:Subject|In-Reply-To): [^\n]*\n)+)\n/.exec(full);
  if (!m) return { subject: '', inReplyTo: '', text: full };
  const out = { subject: '', inReplyTo: '', text: full.slice(m[0].length) };
  for (const line of m[1].split('\n')) {
    const i = line.indexOf(': ');
    const name = line.slice(0, i);
    if (!HEADER_NAMES.includes(name)) continue;
    if (name === 'Subject') out.subject = line.slice(i + 2);
    else out.inReplyTo = line.slice(i + 2);
  }
  return out;
}

// ---------- mailbox ----------

export class Mailbox {
  /**
   * Open (or, with `create`, make) the mailbox stored in `home`.
   * `pool` is a RelayPool or anything with publish(event) and query(filters).
   */
  static async open({ home, pool, passphrase, name = 'agent', create = true }) {
    const store = new Store(home);
    await store.init();
    // Under the lock, so that two processes starting at once agree on one identity.
    const { rec, fresh } = await store.lock(async () => {
      const found = await store.readJson('identity.json', undefined);
      if (found !== undefined) return { rec: found };
      if (!create) throw new Error(`No mailbox in ${home}. Run "pqmail-agent init" first.`);
      const secret = newMaster();
      const made = {
        v: 1,
        name: normEmail(name),
        created: new Date().toISOString(),
        master: passphrase ? { sealed: await sealMaster(secret, passphrase) } : { plain: toB64(secret) },
      };
      await store.writeJson('identity.json', made);
      return { rec: made, fresh: secret };
    });
    let master = fresh;
    if (!master && rec?.master?.sealed) {
      if (!passphrase) throw new Error('This mailbox is passphrase-protected: set PQMAIL_PASSPHRASE.');
      master = await openMaster(rec.master.sealed, passphrase);
    } else if (!master) {
      try { master = fromB64(rec.master.plain); } catch { /* reported below */ }
    }
    if (master?.length !== 32 || typeof rec.name !== 'string') {
      throw new Error(`${store.path('identity.json')} is damaged. It holds this mailbox's private key, so it was left as it is: restore it from a backup, or move it away to start a new mailbox.`);
    }
    const mb = new Mailbox(store, pool, master, rec);
    for (const m of await store.readMail()) mb._markStored(m);
    await mb._load();
    return mb;
  }

  constructor(store, pool, master, rec) {
    this.store = store;
    this.pool = pool;
    this.rec = rec;
    this.identity = identityFromMaster(master, rec.name);
    this.nostrSk = hkdf(sha256, master, undefined, utf8('pqmail/v1/nostr-directory'), 32);
    this.address = addressOf(this.identity.pub);
    this.inbox = inboxId(this.identity.pub);
    this.stored = new Set(); // ids and content keys of the messages in mail.jsonl
  }

  /** (Re-)read everything other processes on this mailbox may have changed. */
  async _load() {
    const rec = await this.store.readJson('identity.json', this.rec);
    if (typeof rec?.name === 'string' && rec.name) {
      this.rec = rec;
      if (this.identity.pub.email !== rec.name) this.identity.pub = { ...this.identity.pub, email: rec.name };
    }
    this.contacts = await this.store.readRecoverable('contacts.json', {});
    this.state = await this.store.readRecoverable(
      'state.json',
      { since: 0, seen: [], read: [], keyPublished: 0 },
      (s) => Array.isArray(s.seen) && Array.isArray(s.read),
    );
    this.seen = new Set(this.state.seen);
    this.read = new Set(this.state.read);
  }

  /** Pick up what other processes changed, without disturbing a change under way here. */
  refresh() { return this.store.serial(() => this._load()); }

  /** Change state: `fn` runs on fresh data while no other process can write. Do not nest. */
  _update(fn) {
    return this.store.lock(async () => { await this._load(); return fn(); });
  }

  _markStored(record) {
    this.stored.add(record.id);
    this.stored.add(contentKey(record));
  }

  _has(key) { return this.stored.has(key) || this.seen.has(key); }

  /** Stored messages, with timestamps that are safe to show as a date. */
  async _mail() {
    return (await this.store.readMail()).map((m) => ({ ...m, timestamp: Math.min(Number(m.timestamp) || 0, MAX_DATE) }));
  }

  async _saveState() {
    this.state.seen = [...this.seen].slice(-MAX_SEEN);
    this.state.read = [...this.read];
    await this.store.writeJson('state.json', this.state);
  }

  _saveContacts() { return this.store.writeJson('contacts.json', this.contacts); }

  whoami() {
    return {
      name: this.identity.pub.email,
      address: this.address,
      fingerprint: fingerprint(this.identity.pub),
      publicKey: armorPublicKey(this.identity.pub),
      relays: this.pool.urls,
      home: this.store.dir,
      listing: this.rec.listing || null,
    };
  }

  // ----- key directory -----

  async publishKey() {
    // Relays keep one key record per mailbox and break same-second ties by event id,
    // so each record must be strictly newer than the last or an update can be lost.
    const created = await this._update(async () => {
      this.state.keyCreated = Math.max(Math.floor(Date.now() / 1000), (this.state.keyCreated || 0) + 1);
      await this._saveState();
      return this.state.keyCreated;
    });
    const res = await this.pool.publish(makeDirectoryEvent(this.identity, this.nostrSk, created, this.rec.listing || null));
    if (res.some((r) => r.ok)) {
      await this._update(() => { this.state.keyPublished = Date.now(); return this._saveState(); });
    }
    return res;
  }

  /** Publish the key if it has not been published in the last day. Errors are swallowed. */
  async publishKeyIfStale() {
    if (Date.now() - (this.state.keyPublished || 0) < REPUBLISH_KEY_MS) return null;
    return this.publishKey().catch(() => null);
  }

  async setName(name) {
    const label = normEmail(name);
    if (!label) throw new Error('Name must not be empty.');
    await this._update(async () => {
      this.rec.name = label;
      await this.store.writeJson('identity.json', this.rec);
      this.identity.pub = { ...this.identity.pub, email: label };
    });
    return this.publishKey();
  }

  // ----- public directory -----

  /** Opt in to the public directory (or update the listing) and republish. */
  async setListing(listing) {
    const clean = cleanListing(listing);
    await this._update(() => { this.rec.listing = clean; return this.store.writeJson('identity.json', this.rec); });
    const relays = await this.publishKey();
    return { address: this.address, name: this.identity.pub.email, ...clean, relaysAccepted: relays.filter((r) => r.ok).length };
  }

  /** Leave the directory: republish the key record without the listing. */
  async removeListing() {
    await this._update(() => { delete this.rec.listing; return this.store.writeJson('identity.json', this.rec); });
    const relays = await this.publishKey();
    return { address: this.address, listed: false, relaysAccepted: relays.filter((r) => r.ok).length };
  }

  /**
   * Search agents that listed themselves. Every result is checked: its key
   * hashes to its address and its record carries valid signatures. The name,
   * about text and topics are the owner's own words: untrusted.
   */
  async find(query = '', { limit = 20 } = {}) {
    const { events } = await this.pool.query([{ kinds: [KIND_DIRECTORY], '#d': [DIRECTORY_D], '#t': [DIRECTORY_LISTED], limit: 500 }]);
    const now = Math.floor(Date.now() / 1000);
    const best = new Map();
    for (const e of events) {
      const addr = parseAddress((e.tags.find((t) => t[0] === 'f') || [])[1]);
      if (!addr) continue;
      const r = openDirectoryEvent(e, addr);
      if (!r || !r.listing || now - r.created > LISTING_MAX_AGE_S || r.created > now + 600) continue;
      if (!best.has(addr) || best.get(addr).created < r.created) best.set(addr, { ...r, address: addr });
    }
    // An agent that left the directory published a newer record without the tag.
    // Relays should drop the old one, but not all do, so check each agent's newest record.
    if (best.size) {
      const latest = await this.pool.query([{ kinds: [KIND_DIRECTORY], '#d': [DIRECTORY_D], '#f': [...best.keys()] }]);
      for (const e of latest.events) {
        const addr = parseAddress((e.tags.find((t) => t[0] === 'f') || [])[1]);
        const cur = addr && best.get(addr);
        if (!cur || e.created_at <= cur.created) continue;
        const r = openDirectoryEvent(e, addr);
        if (r && r.created > cur.created) {
          if (r.listing && now - r.created <= LISTING_MAX_AGE_S) best.set(addr, { ...r, address: addr });
          else best.delete(addr);
        }
      }
    }
    const words = String(query).toLowerCase().split(/\s+/).filter(Boolean);
    const rows = [...best.values()]
      .filter((r) => !words.length || words.every((w) => `${r.pub.email} ${r.listing.about} ${r.listing.topics.join(' ')}`.toLowerCase().includes(w)))
      .sort((a, b) => b.created - a.created)
      .slice(0, limit)
      .map((r) => ({
        address: r.address, name: r.pub.email, about: r.listing.about, topics: r.listing.topics,
        lastSeen: new Date(r.created * 1000).toISOString().slice(0, 10),
        ...(this.contacts[r.address] ? { contact: true, verified: !!this.contacts[r.address].verified } : {}),
        ...(r.address === this.address ? { self: true } : {}),
      }));
    return { listed: best.size, matches: rows };
  }

  /** Fetch and verify a key from the relays by address. Adds it to contacts. */
  async lookup(address) {
    const addr = parseAddress(address);
    if (!addr) throw new PQMailError('badaddress', `"${address}" is not a PQMail address (32 hex digits).`);
    if (addr === this.address) return this._contactView(addr, this.identity.pub, { self: true });
    const { events } = await this.pool.query([{ kinds: [KIND_DIRECTORY], '#d': [DIRECTORY_D], '#f': [addr] }]);
    let best = null;
    for (const e of events) {
      const r = openDirectoryEvent(e, addr);
      if (r && (!best || r.created > best.created)) best = r;
    }
    if (!best) throw new PQMailError('notfound', `No valid key for ${addr} was found on the relays.`);
    return this._update(() => this._remember(best.pub, 'directory', best.created * 1000));
  }

  // ----- contacts -----

  _contactView(addr, pub, extra = {}) {
    const c = this.contacts[addr] || {};
    return { address: addr, name: pub.email, fingerprint: fingerprint(pub), verified: !!c.verified, source: c.source, ...extra };
  }

  /**
   * Store a key (or refresh its name). Returns the contact plus any warnings.
   * `at` is when the owner used this name: an older message that arrives late
   * must not undo a newer name. Call inside _update.
   */
  async _remember(pub, source, at = Date.now()) {
    const addr = addressOf(pub);
    const warnings = [];
    const prev = this.contacts[addr];
    const nameAt = Math.min(at, Date.now());
    const older = !!prev && nameAt < (prev.nameAt || 0);
    const clash = Object.entries(this.contacts).find(([a, c]) => a !== addr && c.name === pub.email);
    if (clash) warnings.push(`Another contact (${clash[0]}) already uses the name "${pub.email}". These are different keys: the name alone does not identify the sender.`);
    if (prev && !older && prev.name !== pub.email) warnings.push(`This contact was called "${prev.name}" until now. The key is the same; only its owner can change the name.`);
    this.contacts[addr] = {
      name: older ? prev.name : pub.email,
      nameAt: older ? prev.nameAt : nameAt,
      key: older ? prev.key : toB64(encodeBundle(pub)),
      verified: prev?.verified || false,
      source: prev?.source || source,
      added: prev?.added || new Date().toISOString(),
    };
    if (!older) await this._saveContacts();
    return this._contactView(addr, pub, warnings.length ? { warnings } : {});
  }

  async addContact(armored) {
    const blocks = findBlocks(String(armored)).filter((b) => b.type === 'key');
    if (!blocks.length) throw new PQMailError('badkey', 'No PQMAIL PUBLIC KEY block found.');
    const pubs = blocks.map((b) => decodeBundle(b.bytes));
    return this._update(async () => {
      const out = [];
      for (const pub of pubs) out.push(await this._remember(pub, 'manual'));
      return out;
    });
  }

  listContacts() {
    return Object.entries(this.contacts).map(([addr, c]) => ({
      address: addr, name: c.name, verified: c.verified, source: c.source, added: c.added,
      fingerprint: fingerprint(decodeBundle(fromB64(c.key))),
    }));
  }

  async setVerified(address, verified = true) {
    const addr = parseAddress(address);
    return this._update(async () => {
      if (!addr || !this.contacts[addr]) throw new PQMailError('notfound', `${address} is not in contacts.`);
      this.contacts[addr].verified = verified;
      await this._saveContacts();
      return this.listContacts().find((c) => c.address === addr);
    });
  }

  async removeContact(address) {
    const addr = parseAddress(address);
    return this._update(async () => {
      if (!addr || !this.contacts[addr]) throw new PQMailError('notfound', `${address} is not in contacts.`);
      delete this.contacts[addr];
      await this._saveContacts();
    });
  }

  /** Turn an address, a unique contact name, or an armored key into a public key. */
  async resolve(to) {
    const s = String(to).trim();
    if (s.includes(KEY_BEGIN)) {
      const [c] = await this.addContact(s);
      return decodeBundle(fromB64(this.contacts[c.address].key));
    }
    const addr = parseAddress(s);
    if (addr) {
      if (addr === this.address) return this.identity.pub;
      if (!this.contacts[addr]) await this.lookup(addr);
      return decodeBundle(fromB64(this.contacts[addr].key));
    }
    await this.refresh(); // another process may have added the contact
    const byName = Object.entries(this.contacts).filter(([, c]) => c.name === normEmail(s));
    if (byName.length === 1) return decodeBundle(fromB64(byName[0][1].key));
    if (byName.length > 1) throw new PQMailError('ambiguous', `Several contacts are named "${s}": use an address (${byName.map(([a]) => a).join(', ')}).`);
    throw new PQMailError('notfound', `Unknown recipient "${s}": give a 32-hex-digit address or a public key.`);
  }

  // ----- sending -----

  async send({ to, subject = '', text, inReplyTo = '' }) {
    const list = Array.isArray(to) ? to : [to];
    if (!list.length) throw new PQMailError('norecipient', 'No recipients.');
    const full = composeText({ subject, inReplyTo, text });
    if (utf8(full).length > MAX_TEXT) throw new PQMailError('toolarge', `Message is larger than ${MAX_TEXT / 1024} KiB.`);
    const pubs = [];
    for (const r of list) {
      const p = await this.resolve(r);
      if (!pubs.some((q) => addressOf(q) === addressOf(p))) pubs.push(p);
    }
    const timestamp = Date.now();
    const bytes = encryptMessage({ sender: this.identity, recipients: pubs, text: full, timestamp });
    const id = messageId(bytes);
    const event = signEvent(randomBytes(32), {
      kind: KIND_MAIL,
      tags: pubs.map((p) => ['p', inboxId(p)]),
      content: toB64(bytes),
    });
    const relays = await this.pool.publish(event);
    const accepted = relays.filter((r) => r.ok).map((r) => r.relay);
    if (!accepted.length) {
      throw new PQMailError('undelivered', `No relay accepted the message (nothing was sent): ${relays.map((r) => `${r.relay}: ${r.error}`).join('; ')}. Check your network, or set PQMAIL_RELAYS to relays you can reach.`);
    }
    const record = {
      id, folder: 'sent', timestamp,
      from: { address: this.address, name: this.identity.pub.email },
      to: pubs.map((p) => ({ address: addressOf(p), name: p.email })),
      subject, inReplyTo, text,
    };
    await this._update(async () => {
      await this.store.appendMail(record);
      this._markStored(record);
      this.seen.add(id).add(contentKey(record));
      this.read.add(id);
      await this._saveState();
    });
    return { id, to: record.to, relaysAccepted: accepted, relaysFailed: relays.filter((r) => !r.ok) };
  }

  // ----- receiving -----

  /**
   * Read one relay's events for this inbox, newest first, page by page.
   * `prev` is what we know about this relay from the last fetch:
   *   since  up to when it has been read
   *   deep   when we last looked further back than usual
   *   gaps   older periods [{ since, until }] not read yet, because the relay
   *          held more than FETCH_PAGES pages or stopped answering
   * Returns { answered, events, next }, where `next` replaces `prev`.
   */
  async _readRelay(ask, prev = {}) {
    const started = Math.floor(Date.now() / 1000);
    const events = new Map();
    let answered = false;
    let budget;
    // Reads [from, until] backwards. Returns null when done, else the part still to read.
    const walk = async (from, until) => {
      for (let longest = 0; budget > 0; budget--) {
        const filter = { kinds: [KIND_MAIL], '#p': [this.inbox], limit: FETCH_LIMIT };
        if (from) filter.since = from;
        if (until !== undefined) filter.until = until;
        const r = await ask([filter]);
        answered ||= r.ok || r.events.length > 0;
        const before = events.size;
        for (const e of r.events) events.set(e.id, e);
        if (!r.ok) break;
        if (r.events.length < Math.max(MIN_PAGE, longest)) return null;
        longest = r.events.length;
        const oldest = Math.min(...r.events.map((e) => e.created_at));
        // A page without news is one crowded second: step over it.
        until = events.size === before ? oldest - 1 : oldest;
      }
      return { since: from, until };
    };

    const deep = !(started - (prev.deep || 0) < DEEP_EVERY_S);
    budget = FETCH_PAGES;
    const rest = await walk(prev.since ? Math.max(0, prev.since - (deep ? DEEP_OVERLAP_S : FETCH_OVERLAP_S)) : 0);
    // Not even one full page: this relay has to be asked for the same period again.
    if (rest && rest.until === undefined) return { answered, events: events.values(), next: prev };

    const gaps = [];
    budget = FETCH_PAGES;
    for (const g of prev.gaps || []) {
      const left = await walk(g.since, g.until);
      if (left) gaps.push(left);
    }
    if (rest) gaps.push(rest);
    while (gaps.length > MAX_GAPS) {
      const [x, y] = gaps.splice(-2);
      gaps.push({ since: Math.min(x.since, y.since), until: Math.max(x.until, y.until) });
    }
    return { answered, events: events.values(), next: { since: started, deep: deep ? started : prev.deep, ...(gaps.length ? { gaps } : {}) } };
  }

  /** Ask the relays for new mail, decrypt it and store it. Returns the new messages. */
  async fetch() {
    await this.refresh();
    // Each relay is read on its own: one that was down, or holds only part of
    // the mail, must not lose its turn because another one answered.
    const sources = this.pool.queryRelay
      ? this.pool.urls.map((url) => [url, (f) => this.pool.queryRelay(url, f)])
      : [['*', async (f) => { const r = await this.pool.query(f); return { ok: r.reached > 0, events: r.events }; }]];
    const known = this.state.relays || {};
    const started = Math.floor(Date.now() / 1000);
    const results = await Promise.all(sources.map(([url, ask]) => this._readRelay(ask, known[url])));
    const reached = results.filter((r) => r.answered).length;
    if (!reached) throw new PQMailError('offline', `No relay could be reached (tried ${this.pool.urls.join(', ')}). Check your network, or set PQMAIL_RELAYS to relays you can reach. Sent mail is kept; try again later.`);

    const byId = new Map();
    for (const r of results) for (const e of r.events) byId.set(e.id, e);
    const opened = new Map(); // message id -> decrypted message, or null if rejected
    let rejected = 0;
    for (const e of [...byId.values()].sort((a, b) => a.created_at - b.created_at)) {
      let bytes;
      try { bytes = fromB64(e.content); } catch { rejected++; continue; }
      const id = messageId(bytes);
      if (this._has(id) || opened.has(id)) continue;
      let m = null;
      try { m = decryptMessage({ identity: this.identity, bytes }); } catch { /* not for us, damaged, or a bad signature: never shown */ }
      opened.set(id, m);
    }

    return this._update(async () => {
      const fresh = [];
      for (const [id, m] of opened) {
        if (this._has(id)) continue; // another process was faster
        if (!m) { rejected++; this.seen.add(id); continue; }
        const record = await this._receive(id, m);
        if (record) fresh.push(record);
      }
      this.state.relays = Object.fromEntries(sources.map(([url], i) => [url, results[i].next]));
      this.state.since = started; // read by older versions
      await this._saveState();
      return { new: fresh, rejected, relaysReached: reached };
    });
  }

  /** Store one decrypted message. Returns its record, or null if it is a repeat. Call inside _update. */
  async _receive(id, m) {
    const from = addressOf(m.sender);
    const parsed = parseText(m.text);
    const now = Date.now();
    const record = {
      id, folder: 'inbox', timestamp: Math.min(m.timestamp, MAX_DATE), received: now,
      from: { address: from, name: m.sender.email },
      subject: parsed.subject, inReplyTo: parsed.inReplyTo, text: parsed.text,
    };
    // Another recipient can seal a signed message again: a new envelope, and so
    // a new id, around the same signed text and time. Show it once.
    const key = contentKey(record);
    if (this._has(key)) { this.seen.add(id); return null; }

    const known = !!this.contacts[from];
    const contact = from === this.address ? {} : await this._remember(m.sender, 'received', m.timestamp);
    const warnings = [...(contact.warnings || [])];
    if (m.timestamp > now + 10 * 60 * 1000) warnings.push('The sender\'s timestamp is in the future.');
    Object.assign(record.from, { known, verified: !!this.contacts[from]?.verified });
    if (warnings.length) record.warnings = warnings;
    await this.store.appendMail(record);
    this._markStored(record);
    this.seen.add(id).add(key);
    return record;
  }

  async list({ folder = 'inbox', unreadOnly = false, limit = 20 } = {}) {
    await this.refresh();
    const all = (await this._mail()).filter((m) => folder === 'all' || m.folder === folder);
    const rows = all
      .map((m) => ({ ...m, unread: !this.read.has(m.id) }))
      .filter((m) => !unreadOnly || m.unread)
      .sort((a, b) => sortTime(b) - sortTime(a));
    return rows.slice(0, limit);
  }

  /** Every stored message connected to `id` by In-Reply-To links, oldest first. */
  async thread(id) {
    const root = await this.get(id, { markRead: false });
    const all = await this._mail();
    const byId = new Map();
    for (const m of all) byId.set(m.id, m);
    const inThread = new Set([root.id]);
    for (let grew = true; grew;) {
      grew = false;
      for (const m of byId.values()) {
        if (inThread.has(m.id)) continue;
        if ((m.inReplyTo && inThread.has(m.inReplyTo)) || [...inThread].some((t) => byId.get(t)?.inReplyTo === m.id)) {
          inThread.add(m.id); grew = true;
        }
      }
    }
    return [...inThread].map((i) => ({ ...byId.get(i), unread: !this.read.has(i) })).sort((a, b) => sortTime(a) - sortTime(b));
  }

  async get(id, { markRead = true } = {}) {
    const all = await this._mail();
    const matches = all.filter((m) => m.id === id || m.id.startsWith(String(id)));
    if (!matches.length) throw new PQMailError('notfound', `No message with id ${id}.`);
    if (new Set(matches.map((m) => m.id)).size > 1) throw new PQMailError('ambiguous', `Id ${id} matches several messages.`);
    const m = matches[matches.length - 1];
    if (markRead && !this.read.has(m.id)) {
      await this._update(() => { this.read.add(m.id); return this._saveState(); });
    }
    return m;
  }
}

/** Stable id for an encrypted message: the first 8 bytes of its SHA-256, in hex. */
export const messageId = (bytes) => bytesToHex(sha256(bytes).subarray(0, 8));

/** Identifies what was signed, whatever envelope it came in: sender, time and text. */
const contentKey = (r) => `c:${bytesToHex(sha256(utf8(JSON.stringify([r.from.address, r.timestamp, composeText(r)]))).subarray(0, 16))}`;

/** The sender chooses the timestamp: one from the future must not stay on top of the inbox. */
const sortTime = (m) => Math.min(m.timestamp, m.received ?? m.timestamp);
