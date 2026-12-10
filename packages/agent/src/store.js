// On-disk state for one agent mailbox. Everything lives under one directory
// (PQMAIL_HOME, default ~/.pqmail-agent):
//
//   identity.json   label + master secret (sealed with a passphrase if one is set)
//   contacts.json   known public keys, keyed by address
//   mail.jsonl      received and sent messages, one JSON object per line
//   state.json      read markers, last fetch time, hashes of messages already seen
import { readFile, writeFile, appendFile, rename, mkdir, chmod } from 'node:fs/promises';
import { join } from 'node:path';
import { homedir } from 'node:os';

export const defaultHome = () => process.env.PQMAIL_HOME || join(homedir(), '.pqmail-agent');

export class Store {
  constructor(dir) { this.dir = dir; }

  path(name) { return join(this.dir, name); }

  async init() {
    await mkdir(this.dir, { recursive: true, mode: 0o700 });
    await chmod(this.dir, 0o700).catch(() => {});
  }

  async readJson(name, fallback) {
    try {
      return JSON.parse(await readFile(this.path(name), 'utf8'));
    } catch (e) {
      if (e.code === 'ENOENT') return fallback;
      throw new Error(`${this.path(name)} is unreadable: ${e.message}`);
    }
  }

  /** Atomic write (temp file + rename), private to the user. */
  async writeJson(name, value) {
    const tmp = this.path(`.${name}.${process.pid}.tmp`);
    await writeFile(tmp, JSON.stringify(value, null, 2) + '\n', { mode: 0o600 });
    await rename(tmp, this.path(name));
  }

  async appendMail(record) {
    await appendFile(this.path('mail.jsonl'), JSON.stringify(record) + '\n', { mode: 0o600 });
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
      try { out.push(JSON.parse(line)); } catch { /* skip a torn last line */ }
    }
    return out;
  }
}
