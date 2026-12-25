// On-disk state for one agent mailbox. Everything lives under one directory
// (PQMAIL_HOME, default ~/.pqmail-agent):
//
//   identity.json   label + master secret (sealed with a passphrase if one is set)
//   contacts.json   known public keys, keyed by address
//   mail.jsonl      received and sent messages, one JSON object per line
//   state.json      read markers, last fetch times, hashes of messages already seen
//   .lock           held while a process changes any of these
//
// Several processes may use one directory at once (one MCP server per agent
// session is common), so changes are made as lock, re-read, change, write.
import { readFile, open, rename, mkdir, chmod, stat, unlink, utimes } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import { homedir, hostname } from 'node:os';
import { join } from 'node:path';

export const defaultHome = () => process.env.PQMAIL_HOME || join(homedir(), '.pqmail-agent');

const LOCK_STALE_MS = 30_000; // a holder refreshes its lock well within this
const LOCK_RETRY_MS = 25;

const isObject = (v) => !!v && typeof v === 'object' && !Array.isArray(v);

function alive(pid) {
  try { process.kill(pid, 0); return true; } catch (e) { return e.code !== 'ESRCH'; }
}

export class Store {
  constructor(dir) {
    this.dir = dir;
    this.queue = Promise.resolve();
  }

  path(name) { return join(this.dir, name); }

  async init() {
    await mkdir(this.dir, { recursive: true, mode: 0o700 });
    await chmod(this.dir, 0o700).catch(() => {});
  }

  // ---------- locking ----------

  /** Run `fn` after every earlier serial or lock call in this process. Do not nest. */
  serial(fn) {
    const run = this.queue.then(fn);
    this.queue = run.catch(() => {});
    return run;
  }

  /** Run `fn` while no other call or process changes this mailbox. Do not nest. */
  lock(fn) {
    return this.serial(async () => {
      const release = await this._acquire();
      try { return await fn(); } finally { await release(); }
    });
  }

  async _acquire() {
    const file = this.path('.lock');
    const token = `${process.pid} ${hostname()} ${randomUUID()}`;
    for (;;) {
      try {
        const fh = await open(file, 'wx', 0o600);
        try { await fh.writeFile(token); } finally { await fh.close(); }
        const beat = setInterval(() => { const t = new Date(); utimes(file, t, t).catch(() => {}); }, LOCK_STALE_MS / 6);
        beat.unref();
        return async () => {
          clearInterval(beat);
          if (await readFile(file, 'utf8').catch(() => '') === token) await unlink(file).catch(() => {});
        };
      } catch (e) {
        if (e.code !== 'EEXIST') throw e;
      }
      if (await this._lockAbandoned(file)) await this._breakLock(file);
      else await new Promise((r) => setTimeout(r, LOCK_RETRY_MS + Math.random() * LOCK_RETRY_MS));
    }
  }

  /**
   * Remove an abandoned lock. One process at a time, and only after looking
   * again: otherwise a slow one could remove the lock its successor just took.
   */
  async _breakLock(file) {
    const guard = `${file}.break`;
    try {
      await (await open(guard, 'wx', 0o600)).close();
    } catch (e) {
      if (e.code !== 'EEXIST') throw e;
      const s = await stat(guard).catch(() => null);
      if (s && Date.now() - s.mtimeMs > LOCK_STALE_MS) await unlink(guard).catch(() => {});
      await new Promise((r) => setTimeout(r, LOCK_RETRY_MS));
      return;
    }
    try {
      if (await this._lockAbandoned(file)) await unlink(file).catch(() => {});
    } finally {
      await unlink(guard).catch(() => {});
    }
  }

  async _lockAbandoned(file) {
    try {
      const age = Date.now() - (await stat(file)).mtimeMs;
      if (age > LOCK_STALE_MS) return true;
      const [pid, host] = (await readFile(file, 'utf8')).split(' ');
      return !!host && host === hostname() && Number(pid) > 0 && !alive(Number(pid));
    } catch {
      return false; // released in the meantime
    }
  }

  // ---------- JSON files ----------

  async readJson(name, fallback) {
    try {
      return JSON.parse(await readFile(this.path(name), 'utf8'));
    } catch (e) {
      if (e.code === 'ENOENT') return fallback;
      throw new Error(`${this.path(name)} is unreadable: ${e.message}`);
    }
  }

  /**
   * Read a file the mailbox can work without. If it is damaged, keep it under
   * another name and carry on with the fallback instead of refusing to open.
   */
  async readRecoverable(name, fallback, valid = () => true) {
    let text;
    try { text = await readFile(this.path(name), 'utf8'); } catch (e) {
      if (e.code === 'ENOENT') return fallback;
      throw new Error(`${this.path(name)} is unreadable: ${e.message}`);
    }
    try {
      const v = JSON.parse(text);
      if (isObject(v) && valid(v)) return v;
    } catch { /* damaged */ }
    const aside = this.path(`${name}.damaged-${Date.now()}`);
    await rename(this.path(name), aside).catch(() => {});
    console.error(`pqmail-agent: ${this.path(name)} was damaged; kept as ${aside} and started a new one.`);
    return fallback;
  }

  /** Atomic write (temp file, flush, rename), private to the user. */
  async writeJson(name, value) {
    const tmp = this.path(`.${name}.${process.pid}.${randomUUID()}.tmp`);
    try {
      const fh = await open(tmp, 'wx', 0o600);
      try {
        await fh.writeFile(JSON.stringify(value, null, 2) + '\n');
        await fh.sync();
      } finally { await fh.close(); }
      await rename(tmp, this.path(name));
    } catch (e) {
      await unlink(tmp).catch(() => {});
      throw e;
    }
  }

  // ---------- mail ----------

  async appendMail(record) {
    const fh = await open(this.path('mail.jsonl'), 'a+', 0o600);
    try {
      // A write cut short leaves a line without an end. Start a new line, or
      // this record would be glued to the broken one and lost with it.
      const { size } = await fh.stat();
      let lead = '';
      if (size > 0) {
        const last = Buffer.alloc(1);
        await fh.read(last, 0, 1, size - 1);
        if (last[0] !== 0x0a) lead = '\n';
      }
      await fh.appendFile(lead + JSON.stringify(record) + '\n');
    } finally { await fh.close(); }
  }

  async readMail() {
    let text;
    try { text = await readFile(this.path('mail.jsonl'), 'utf8'); } catch (e) {
      if (e.code === 'ENOENT') return [];
      throw e;
    }
    const out = [];
    for (const line of text.split('\n')) {
      if (!line) continue;
      let m;
      try { m = JSON.parse(line); } catch { continue; /* a torn line */ }
      if (isObject(m) && typeof m.id === 'string' && typeof m.text === 'string' && isObject(m.from)) out.push(m);
    }
    return out;
  }
}
