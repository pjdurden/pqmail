// Isolated compose frame. The plaintext is typed here, on the extension's
// origin, and only the encrypted block is handed back to the Gmail page.
import { send, h, clear, unlockForm, setupNeeded } from './common.js';

const app = document.getElementById('app');
let params = { id: '', to: [] };
try { params = JSON.parse(decodeURIComponent(location.hash.slice(1))); } catch { /* opened without parameters */ }
const GMAIL_CLIP_BYTES = 95 * 1024; // Gmail hides the rest of a message beyond ~102 KB

const close = () => send({ type: 'frameClose', id: params.id });
const parseEmails = (s) => [...new Set(s.split(/[\s,;]+/).map((x) => x.trim().toLowerCase()).filter(Boolean))];

document.addEventListener('keydown', (ev) => { if (ev.key === 'Escape' && !document.getElementById('text')?.value) close(); });

async function render() {
  clear(app);
  const status = await send({ type: 'status' });
  const title = h('h2', {}, '🔒 Encrypted message');
  if (!status.hasIdentity) { app.append(title, setupNeeded(), h('div', { class: 'foot' }, h('button', { onclick: close }, 'Close'))); return; }
  if (!status.unlocked) {
    app.append(title, unlockForm(render, 'Enter your PQMail passphrase to write an encrypted message.'),
      h('div', { class: 'foot' }, h('button', { onclick: close }, 'Cancel')));
    return;
  }

  const to = h('input', { type: 'text', id: 'to', value: (params.to || []).join(', '), placeholder: 'name@example.com, …', spellcheck: false });
  const chips = h('div', { class: 'chips', 'aria-live': 'polite' });
  const text = h('textarea', { id: 'text', placeholder: 'Write your message here. It is encrypted before it reaches Gmail.' });
  const err = h('div', { class: 'error', role: 'alert' });
  const size = h('span', { class: 'small muted' });
  const go = h('button', { class: 'primary', id: 'encrypt' }, 'Encrypt and insert');
  let discardArmed = false;
  const cancel = h('button', { id: 'cancel', onclick: () => {
    if (!text.value || discardArmed) return close();
    discardArmed = true; cancel.textContent = 'Discard message?'; cancel.className = 'danger';
  } }, 'Cancel');

  async function refreshChips() {
    const emails = parseEmails(to.value);
    const res = await send({ type: 'lookup', emails });
    clear(chips);
    if (!res.ok) return;
    const label = { verified: ['ok', 'verified key'], known: ['none', 'key saved, not verified'], self: ['ok', 'you'], none: ['bad', 'no key saved'] };
    for (const r of res.results) chips.append(h('span', { class: 'badge ' + label[r.status][0] }, `${r.email}: ${label[r.status][1]}`));
    if (res.results.some((r) => r.status === 'none')) {
      chips.append(h('span', { class: 'small muted' }, 'Ask them to send you their PQMail public key first.'));
    }
  }
  let t = null;
  to.addEventListener('input', () => { clearTimeout(t); t = setTimeout(refreshChips, 250); });

  function refreshSize() {
    const n = parseEmails(to.value).length + 1;
    const est = Math.ceil((new TextEncoder().encode(text.value).length + 6700 + 1176 * n) * 4 / 3 * 65 / 64);
    size.textContent = est > GMAIL_CLIP_BYTES ? 'This message is long: Gmail may cut it off, and it will not decrypt. Shorten it or split it.' : '';
    size.className = 'small ' + (est > GMAIL_CLIP_BYTES ? 'error' : 'muted');
  }
  text.addEventListener('input', () => { refreshSize(); if (discardArmed) { discardArmed = false; cancel.textContent = 'Cancel'; cancel.className = ''; } });

  go.addEventListener('click', async () => {
    err.textContent = '';
    if (!text.value.trim()) { err.textContent = 'Write a message first.'; return; }
    go.disabled = true; go.textContent = 'Encrypting…';
    let res = await send({ type: 'encrypt', recipients: parseEmails(to.value), text: text.value });
    if (res.ok) res = await send({ type: 'frameInsert', id: params.id, armored: res.armored });
    if (res.ok) return; // the Gmail page closes this frame
    go.disabled = false; go.textContent = 'Encrypt and insert';
    if (res.code === 'locked') return render();
    err.textContent = res.error;
  });

  app.append(title,
    h('label', { for: 'to' }, 'Encrypt for (you can always read your own sent messages)'), to, chips,
    h('label', { for: 'text' }, 'Message'), text, err,
    h('div', { class: 'foot' }, size, h('span', { class: 'grow' }), cancel, go));
  refreshChips();
  (to.value ? text : to).focus();
}

render();
