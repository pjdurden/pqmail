// Minimal Nostr client: event signing (NIP-01) and a pool that publishes to and
// queries several relays at once. Relays only ever carry ciphertext and public
// key records; nothing here is trusted for confidentiality or authenticity.
//
// Besides wss:// relays, a `file:///some/dir` URL is accepted. It stores events
// in a local JSONL file and is used for offline tests and for agents that share
// a disk.
import { schnorr } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { appendFile, readFile, mkdir } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';

const te = new TextEncoder();

/** Largest event content we will accept from a relay (bytes of JSON text). */
export const MAX_EVENT_CONTENT = 256 * 1024;
/** Longer relay messages are dropped unparsed; an event that fits the limit above is far shorter. */
const MAX_FRAME = 1024 * 1024;
/** Events read for one query without a limit before the relay is cut off. */
const MAX_EVENTS = 5000;

export const publicKeyOf = (sk) => bytesToHex(schnorr.getPublicKey(sk));

function eventHash(e) {
  return sha256(te.encode(JSON.stringify([0, e.pubkey, e.created_at, e.kind, e.tags, e.content])));
}

/** Build and sign an event with a 32-byte secp256k1 secret key. */
export function signEvent(sk, { kind, tags = [], content = '', created_at = Math.floor(Date.now() / 1000) }) {
  const e = { pubkey: publicKeyOf(sk), created_at, kind, tags, content };
  const hash = eventHash(e);
  return { id: bytesToHex(hash), ...e, sig: bytesToHex(schnorr.sign(hash, sk)) };
}

const isHex = (v, n) => typeof v === 'string' && v.length === n && /^[0-9a-f]+$/.test(v);

/** True if `e` has the shape of a Nostr event within our limits. Says nothing about its signature. */
function isEvent(e) {
  return !!e && typeof e === 'object'
    && typeof e.content === 'string' && e.content.length <= MAX_EVENT_CONTENT
    && Number.isSafeInteger(e.kind) && Number.isSafeInteger(e.created_at)
    && Array.isArray(e.tags) && e.tags.every((t) => Array.isArray(t) && t.every((v) => typeof v === 'string'))
    && isHex(e.id, 64) && isHex(e.pubkey, 64) && isHex(e.sig, 128);
}

const checked = new Set(); // signatures already found good: the same event comes from several relays
const MAX_CHECKED = 10000;

/** Check shape, id and signature of an event received from a relay. */
export function verifyEvent(e) {
  try {
    if (!isEvent(e)) return false;
    const hash = eventHash(e);
    if (bytesToHex(hash) !== e.id) return false;
    // The id was just recomputed from the content, so these two name one exact check.
    const key = e.id + e.sig;
    if (checked.has(key)) return true;
    if (!schnorr.verify(hexToBytes(e.sig), hash, hexToBytes(e.pubkey))) return false;
    if (checked.size >= MAX_CHECKED) checked.clear();
    checked.add(key);
    return true;
  } catch {
    return false;
  }
}

/** NIP-01 filter matching, for the parts of filters this package uses. */
export function matches(filter, e) {
  if (filter.kinds && !filter.kinds.includes(e.kind)) return false;
  if (filter.authors && !filter.authors.includes(e.pubkey)) return false;
  if (filter.since && e.created_at < filter.since) return false;
  if (filter.until && e.created_at > filter.until) return false;
  for (const [k, vals] of Object.entries(filter)) {
    if (k[0] !== '#') continue;
    const name = k.slice(1);
    if (!e.tags.some((t) => t[0] === name && vals.includes(t[1]))) return false;
  }
  return true;
}

// ---------- relays ----------

class WsRelay {
  constructor(url, timeoutMs) { this.url = url; this.timeoutMs = timeoutMs; }

  /** Open a socket, run `onOpen`, feed messages to `onMsg` until it returns true or we time out. */
  _session(onOpen, onMsg) {
    return new Promise((resolve) => {
      let ws;
      let done = false;
      const finish = (v) => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        try { ws?.close(); } catch { /* ignore */ }
        resolve(v);
      };
      const timer = setTimeout(() => finish({ ok: false, error: 'timeout' }), this.timeoutMs);
      try { ws = new WebSocket(this.url); } catch (e) { return finish({ ok: false, error: String(e.message || e) }); }
      ws.onerror = () => finish({ ok: false, error: 'connection failed' });
      ws.onclose = () => finish({ ok: false, error: 'closed' });
      ws.onopen = () => onOpen(ws);
      ws.onmessage = (m) => {
        if (typeof m.data === 'string' && m.data.length > MAX_FRAME) return;
        let d;
        try { d = JSON.parse(typeof m.data === 'string' ? m.data : ''); } catch { return; }
        if (!Array.isArray(d)) return;
        const r = onMsg(d);
        if (r) finish(r);
      };
    });
  }

  publish(event) {
    return this._session(
      (ws) => ws.send(JSON.stringify(['EVENT', event])),
      (d) => (d[0] === 'OK' && d[1] === event.id ? { ok: !!d[2], error: d[2] ? undefined : String(d[3] || 'rejected') } : null),
    );
  }

  async query(filters) {
    const events = [];
    const max = filters.every((f) => f.limit) ? filters.reduce((n, f) => n + f.limit, 0) : MAX_EVENTS;
    const r = await this._session(
      (ws) => ws.send(JSON.stringify(['REQ', 'q', ...filters])),
      (d) => {
        if (d[0] === 'EVENT' && d[1] === 'q') {
          events.push(d[2]);
          return events.length >= max ? { ok: true } : null; // all we asked for: do not wait for more
        }
        if (d[0] === 'EOSE' && d[1] === 'q') return { ok: true };
        if (d[0] === 'CLOSED' && d[1] === 'q') return { ok: false, error: String(d[2] || 'closed') };
        return null;
      },
    );
    // A timeout after some events still yields what arrived.
    return { ...r, events };
  }
}

class FileRelay {
  constructor(url) {
    this.dir = fileURLToPath(url);
    this.file = join(this.dir, 'events.jsonl');
  }

  async _all() {
    try {
      // Another process may be halfway through a line, or have died there: skip it.
      return (await readFile(this.file, 'utf8')).split('\n').flatMap((l) => {
        try { const e = JSON.parse(l); return isEvent(e) ? [e] : []; } catch { return []; }
      });
    } catch (e) {
      if (e.code === 'ENOENT') return [];
      throw e;
    }
  }

  async publish(event) {
    if (!verifyEvent(event)) return { ok: false, error: 'invalid: bad signature' };
    await mkdir(this.dir, { recursive: true });
    await appendFile(this.file, JSON.stringify(event) + '\n');
    return { ok: true };
  }

  async query(filters) {
    let all = await this._all();
    // Parameterized replaceable events (30000-39999): keep the newest per pubkey/kind/d.
    const latest = new Map();
    for (const e of all) {
      if (e.kind < 30000 || e.kind >= 40000) continue;
      const d = e.tags.find((t) => t[0] === 'd')?.[1] ?? '';
      const k = `${e.pubkey}:${e.kind}:${d}`;
      const cur = latest.get(k);
      // NIP-01: newest wins; on a tie, the lowest id.
      if (!cur || cur.created_at < e.created_at || (cur.created_at === e.created_at && e.id < cur.id)) latest.set(k, e);
    }
    all = all.filter((e) => e.kind < 30000 || e.kind >= 40000 || latest.get(`${e.pubkey}:${e.kind}:${e.tags.find((t) => t[0] === 'd')?.[1] ?? ''}`) === e);
    // Like real relays: newest first, at most `limit` per filter.
    const out = new Map();
    for (const f of filters) {
      const hit = all.filter((e) => matches(f, e)).sort((a, b) => b.created_at - a.created_at);
      for (const e of f.limit ? hit.slice(0, f.limit) : hit) out.set(e.id, e);
    }
    return { ok: true, events: [...out.values()] };
  }
}

export const DEFAULT_RELAYS = [
  'wss://relay.damus.io',
  'wss://nos.lol',
  'wss://relay.primal.net',
  'wss://nostr.mom',
  'wss://relay.snort.social',
];

export function parseRelayList(str) {
  const list = String(str || '').split(/[\s,]+/).filter(Boolean);
  for (const u of list) {
    if (!/^(wss?|file):\/\//.test(u)) throw new Error(`Not a relay URL: ${u}`);
  }
  return list;
}

/** Publishes to and queries every relay in parallel. */
export class RelayPool {
  constructor(urls = DEFAULT_RELAYS, { timeoutMs = 8000 } = {}) {
    if (!urls.length) throw new Error('No relays configured.');
    this.urls = urls;
    this.relays = urls.map((u) => (u.startsWith('file:') ? new FileRelay(u) : new WsRelay(u, timeoutMs)));
  }

  /** Returns [{ relay, ok, error? }]. */
  async publish(event) {
    const res = await Promise.all(this.relays.map((r) => r.publish(event).catch((e) => ({ ok: false, error: String(e.message || e) }))));
    return res.map((r, i) => ({ relay: this.urls[i], ...r }));
  }

  /**
   * Ask one relay. Returns { ok, events, error? } with the events verified and
   * de-duplicated. `ok` means the relay answered in full; without it, `events`
   * holds whatever arrived first.
   */
  async queryRelay(url, filters) {
    const r = await this.relays[this.urls.indexOf(url)].query(filters).catch((e) => ({ ok: false, error: String(e.message || e), events: [] }));
    const byId = new Map();
    for (const e of r.events) {
      if (isEvent(e) && !byId.has(e.id) && filters.some((f) => matches(f, e)) && verifyEvent(e)) byId.set(e.id, e);
    }
    return { ...r, events: [...byId.values()] };
  }

  /** Returns { events (verified, de-duplicated), reached (relay count that answered) }. */
  async query(filters) {
    const res = await Promise.all(this.urls.map((u) => this.queryRelay(u, filters)));
    const byId = new Map();
    for (const r of res) for (const e of r.events) byId.set(e.id, e);
    return { events: [...byId.values()], reached: res.filter((r) => r.ok || r.events.length).length };
  }
}
