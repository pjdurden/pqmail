// Background service worker: owns the keys and does all the cryptography.
// Sensitive requests are only accepted from the extension's own pages
// (popup, settings, and the isolated editor/viewer frames), never from the
// content script that lives inside the Gmail page.
import * as F from 'pqmail';
import { sealMaster, openMaster } from 'pqmail/vault';

const EXT_ORIGIN = chrome.runtime.getURL('');
const DEFAULT_AUTOLOCK_MIN = 60;
const ALARM = 'pqmail-autolock';

let cachedIdentity = null; // derived keys, memory only

const local = {
  get: async (k) => (await chrome.storage.local.get(k))[k],
  set: (k, v) => chrome.storage.local.set({ [k]: v }),
};

async function getContacts() { return (await local.get('contacts')) || {}; }

let contactQueue = Promise.resolve();
/** Run `fn` on the contacts with no other change in between; two at once would drop one. */
function withContacts(fn) {
  const run = contactQueue.then(async () => fn(await getContacts()));
  contactQueue = run.catch(() => {});
  return run;
}
async function getSettings() { return { autoLockMin: DEFAULT_AUTOLOCK_MIN, ...((await local.get('settings')) || {}) }; }

async function armAutoLock() {
  const { autoLockMin } = await getSettings();
  await chrome.alarms.clear(ALARM);
  if (autoLockMin > 0) chrome.alarms.create(ALARM, { delayInMinutes: autoLockMin });
}

async function lock() {
  cachedIdentity = null;
  await chrome.storage.session.remove('master');
  await chrome.alarms.clear(ALARM);
}

chrome.alarms.onAlarm.addListener((a) => { if (a.name === ALARM) lock(); });

async function setUnlocked(master, email) {
  await chrome.storage.session.set({ master: F.toB64(master) });
  cachedIdentity = F.identityFromMaster(master, email);
  await armAutoLock();
}

/** Returns the unlocked identity, or null if locked / not set up. */
async function getIdentity({ touch = true } = {}) {
  const stored = await local.get('identity');
  if (!stored) return null;
  if (!cachedIdentity) {
    const { master } = await chrome.storage.session.get('master');
    if (!master) return null;
    cachedIdentity = F.identityFromMaster(F.fromB64(master), stored.email);
  }
  if (touch) await armAutoLock();
  return cachedIdentity;
}

function fail(code, message, extra = {}) { return { ok: false, code, error: message, ...extra }; }
const ok = (data = {}) => ({ ok: true, ...data });

async function requireIdentity() {
  const stored = await local.get('identity');
  if (!stored) throw Object.assign(new Error('PQMail is not set up yet.'), { code: 'noidentity' });
  const id = await getIdentity();
  if (!id) throw Object.assign(new Error('PQMail is locked.'), { code: 'locked' });
  return id;
}

function contactView(email, c) {
  const pub = F.decodeBundle(F.fromB64(c.bundle));
  return { email, fingerprint: F.fingerprint(pub), verified: !!c.verified, addedAt: c.addedAt };
}

/** How much we know about a key that signed a message. */
async function assessSender(pub, fromEmail, self) {
  const fp = F.fingerprint(pub);
  if (self && F.fingerprint(self.pub) === fp) return { trust: 'self', email: self.pub.email };
  const contacts = await getContacts();
  const matches = Object.entries(contacts).filter(([, c]) => F.fingerprint(F.decodeBundle(F.fromB64(c.bundle))) === fp);
  const from = F.normEmail(fromEmail);
  if (matches.length) {
    const hit = matches.find(([e]) => e === from) || matches[0];
    return { trust: hit[1].verified ? 'verified' : 'known', email: hit[0], addressDiffers: !!from && hit[0] !== from };
  }
  // Unknown key. Is there a saved contact for this address with a different key?
  for (const e of [from, pub.email]) {
    if (e && contacts[e]) return { trust: 'changed', email: e };
  }
  return { trust: 'unknown', email: from || pub.email };
}

// ---------- handlers callable by extension pages only ----------

const pageHandlers = {
  async createIdentity({ email, passphrase }) {
    if (await local.get('identity')) return fail('exists', 'A key already exists on this browser.');
    email = F.normEmail(email);
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return fail('email', 'Enter a valid email address.');
    if (typeof passphrase !== 'string' || passphrase.length < 10) return fail('passphrase', 'Use a passphrase of at least 10 characters.');
    const master = F.newMaster();
    const vault = await sealMaster(master, passphrase);
    const id = F.identityFromMaster(master, email);
    await local.set('identity', { email, vault, bundle: F.toB64(F.encodeBundle(id.pub)), createdAt: Date.now() });
    await setUnlocked(master, email);
    return ok({ fingerprint: F.fingerprint(id.pub) });
  },

  async unlock({ passphrase }) {
    const stored = await local.get('identity');
    if (!stored) return fail('noidentity', 'PQMail is not set up yet.');
    try {
      const master = await openMaster(stored.vault, String(passphrase || ''));
      await setUnlocked(master, stored.email);
      return ok();
    } catch (e) {
      return fail(e.code || 'error', e.message);
    }
  },

  async lock() { await lock(); return ok(); },

  async exportRecovery() {
    const stored = await local.get('identity');
    if (!stored) return fail('noidentity', 'PQMail is not set up yet.');
    return ok({ json: JSON.stringify({ app: 'pqmail', kind: 'recovery', email: stored.email, vault: stored.vault, createdAt: stored.createdAt }, null, 2) });
  },

  async importRecovery({ json, passphrase }) {
    if (await local.get('identity')) return fail('exists', 'A key already exists on this browser.');
    let rec;
    try { rec = JSON.parse(json); } catch { return fail('badfile', 'That is not a PQMail recovery file.'); }
    if (!rec || rec.app !== 'pqmail' || !rec.vault || !rec.email) return fail('badfile', 'That is not a PQMail recovery file.');
    try {
      const master = await openMaster(rec.vault, String(passphrase || ''));
      const email = F.normEmail(rec.email);
      const id = F.identityFromMaster(master, email);
      await local.set('identity', { email, vault: rec.vault, bundle: F.toB64(F.encodeBundle(id.pub)), createdAt: rec.createdAt || Date.now() });
      await setUnlocked(master, email);
      return ok({ fingerprint: F.fingerprint(id.pub) });
    } catch (e) {
      return fail(e.code || 'badfile', e.message);
    }
  },

  async deleteIdentity({ confirm }) {
    if (confirm !== 'DELETE') return fail('confirm', 'Type DELETE to confirm.');
    await lock();
    await chrome.storage.local.remove('identity');
    return ok();
  },

  async setAutoLock({ minutes }) {
    const n = Math.max(0, Math.min(24 * 60, Math.round(Number(minutes) || 0)));
    await local.set('settings', { ...(await getSettings()), autoLockMin: n });
    if (await getIdentity({ touch: false })) await armAutoLock();
    return ok({ autoLockMin: n });
  },

  async contacts() {
    const contacts = await getContacts();
    return ok({ contacts: Object.entries(contacts).map(([e, c]) => contactView(e, c)).sort((a, b) => a.email.localeCompare(b.email)) });
  },

  async lookup({ emails }) {
    const contacts = await getContacts();
    const stored = await local.get('identity');
    return ok({
      results: (emails || []).map(F.normEmail).filter(Boolean).map((email) => {
        if (stored && email === stored.email) return { email, status: 'self' };
        const c = contacts[email];
        return { email, status: c ? (c.verified ? 'verified' : 'known') : 'none' };
      }),
    });
  },

  async inspectKey({ b64, fromEmail }) {
    const pub = F.decodeBundle(F.fromB64(b64));
    const fp = F.fingerprint(pub);
    const stored = await local.get('identity');
    const isSelf = !!stored && F.fingerprint(F.decodeBundle(F.fromB64(stored.bundle))) === fp;
    const from = F.normEmail(fromEmail);
    const target = from || pub.email;
    const existing = (await getContacts())[target];
    let state = 'new';
    if (existing) state = contactView(target, existing).fingerprint === fp ? 'same' : 'different';
    return ok({
      claimedEmail: pub.email, fromEmail: from || null, targetEmail: target, fingerprint: fp, isSelf, state,
      verified: state === 'same' && !!existing.verified,
      existingFingerprint: state === 'different' ? contactView(target, existing).fingerprint : null,
    });
  },

  async saveContact({ b64, email, replace }) {
    const pub = F.decodeBundle(F.fromB64(b64));
    email = F.normEmail(email);
    if (!email) return fail('email', 'No email address for this key.');
    const fp = F.fingerprint(pub);
    return withContacts(async (contacts) => {
      if (contacts[email]) {
        const same = contactView(email, contacts[email]).fingerprint === fp;
        if (same) return ok({ fingerprint: fp, unchanged: true });
        if (!replace) return fail('different', 'A different key is already saved for this address.');
      }
      contacts[email] = { bundle: F.toB64(F.encodeBundle({ ...pub, email })), addedAt: Date.now(), verified: false };
      await local.set('contacts', contacts);
      return ok({ fingerprint: fp });
    });
  },

  async addContactFromText({ text, email }) {
    const block = F.findBlocks(text).find((b) => b.type === 'key');
    if (!block) return fail('badkey', 'No PQMail public key block found in that text.');
    const pub = F.decodeBundle(block.bytes);
    return pageHandlers.saveContact({ b64: F.toB64(block.bytes), email: F.normEmail(email) || pub.email, replace: false });
  },

  async setVerified({ email, verified }) {
    email = F.normEmail(email);
    return withContacts(async (contacts) => {
      if (!contacts[email]) return fail('missing', 'No such contact.');
      contacts[email].verified = !!verified;
      await local.set('contacts', contacts);
      return ok();
    });
  },

  async deleteContact({ email }) {
    return withContacts(async (contacts) => {
      delete contacts[F.normEmail(email)];
      await local.set('contacts', contacts);
      return ok();
    });
  },

  async encrypt({ recipients, text }) {
    const id = await requireIdentity();
    const emails = [...new Set((recipients || []).map(F.normEmail).filter(Boolean))];
    if (!emails.length) return fail('norecipients', 'Add at least one recipient.');
    const contacts = await getContacts();
    const missing = emails.filter((e) => e !== id.pub.email && !contacts[e]);
    if (missing.length) return fail('missing', `No saved key for: ${missing.join(', ')}`, { missing });
    const pubs = emails.filter((e) => e !== id.pub.email).map((e) => F.decodeBundle(F.fromB64(contacts[e].bundle)));
    const bytes = F.encryptMessage({ sender: id, recipients: pubs, text: String(text ?? '') });
    return ok({ armored: F.armorMessage(bytes) });
  },

  async decrypt({ b64, fromEmail }) {
    const id = await requireIdentity();
    const out = F.decryptMessage({ identity: id, bytes: F.fromB64(b64) });
    const assessment = await assessSender(out.sender, fromEmail, id);
    return ok({
      text: out.text, timestamp: out.timestamp,
      sender: { claimedEmail: out.sender.email, fingerprint: out.senderFingerprint, ...assessment },
      senderBundle: F.toB64(F.encodeBundle(out.sender)),
    });
  },

  // --- relays between an isolated frame and the content script of its own tab ---
  async frameFetch({ id }, sender) { return toTab(sender, { type: 'pq:fetch', id }); },
  async frameInsert({ id, armored }, sender) { return toTab(sender, { type: 'pq:insert', id, armored }); },
  async frameResize({ id, height }, sender) { return toTab(sender, { type: 'pq:resize', id, height }); },
  async frameClose({ id }, sender) { return toTab(sender, { type: 'pq:close', id }); },
};

async function toTab(sender, msg) {
  if (!sender.tab) return fail('notab', 'Not running inside a tab.');
  try {
    return (await chrome.tabs.sendMessage(sender.tab.id, msg, { frameId: 0 })) || fail('noreply', 'The page did not respond.');
  } catch (e) {
    return fail('noreply', 'The page did not respond. Reload Gmail and try again.');
  }
}

// ---------- handlers also callable by the content script (nothing secret) ----------

const openHandlers = {
  async status() {
    const stored = await local.get('identity');
    if (!stored) return ok({ hasIdentity: false, unlocked: false });
    const id = await getIdentity({ touch: false });
    const pub = F.decodeBundle(F.fromB64(stored.bundle));
    return ok({ hasIdentity: true, unlocked: !!id, email: stored.email, fingerprint: F.fingerprint(pub), ...(await getSettings()) });
  },
  async myKeyBlock() {
    const stored = await local.get('identity');
    if (!stored) return fail('noidentity', 'PQMail is not set up yet.');
    return ok({ armored: F.armorKey(F.fromB64(stored.bundle)), email: stored.email });
  },
  async openOptions() { await chrome.runtime.openOptionsPage(); return ok(); },
};

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || typeof msg.type !== 'string' || sender.id !== chrome.runtime.id) return false;
  const fromExtensionPage = typeof sender.url === 'string' && sender.url.startsWith(EXT_ORIGIN);
  const handler = Object.hasOwn(openHandlers, msg.type) ? openHandlers[msg.type]
    : (fromExtensionPage && Object.hasOwn(pageHandlers, msg.type) ? pageHandlers[msg.type] : null);
  if (!handler) { sendResponse(fail('denied', 'Not allowed.')); return false; }
  Promise.resolve()
    .then(() => handler(msg, sender))
    .then(sendResponse, (e) => sendResponse(fail(e.code || 'error', e.message || 'Something went wrong.')));
  return true;
});

chrome.runtime.onInstalled.addListener(async ({ reason }) => {
  if (reason === 'install' && !(await local.get('identity'))) chrome.runtime.openOptionsPage();
});
