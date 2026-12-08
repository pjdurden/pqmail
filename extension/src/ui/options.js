import { send, h, clear, unlockForm, fpEl } from './common.js';

const app = document.getElementById('app');

function download(name, text) {
  const a = h('a', { href: URL.createObjectURL(new Blob([text], { type: 'application/json' })), download: name });
  document.body.append(a); a.click(); a.remove();
}

async function render() {
  clear(app);
  const s = await send({ type: 'status' });
  app.append(h('header', {}, h('h1', {}, 'PQMail'),
    h('p', { class: 'muted' }, 'Post-quantum encryption for Gmail. Your private key stays on this browser.')));
  if (!s.hasIdentity) { app.append(setupCard(), restoreCard()); return; }
  app.append(identityCard(s), await contactsCard(), addContactCard(), dangerCard());
}

function setupCard() {
  const email = h('input', { type: 'email', id: 'email', placeholder: 'you@gmail.com', autocomplete: 'email' });
  const p1 = h('input', { type: 'password', id: 'pass1', autocomplete: 'new-password' });
  const p2 = h('input', { type: 'password', id: 'pass2', autocomplete: 'new-password' });
  const err = h('div', { class: 'error', role: 'alert' });
  const btn = h('button', { class: 'primary', id: 'create', type: 'submit' }, 'Create my key');
  return h('form', { class: 'card', onsubmit: async (ev) => {
    ev.preventDefault();
    err.textContent = '';
    if (p1.value !== p2.value) { err.textContent = 'The two passphrases do not match.'; return; }
    btn.disabled = true; btn.textContent = 'Creating…';
    const res = await send({ type: 'createIdentity', email: email.value, passphrase: p1.value });
    if (res.ok) return render();
    btn.disabled = false; btn.textContent = 'Create my key';
    err.textContent = res.error;
  } },
    h('h2', {}, 'Create your key'),
    h('p', { class: 'muted' }, 'The passphrase protects your private key on this computer. There is no reset: if you forget it, mail encrypted to you cannot be read.'),
    h('div', { class: 'narrow' },
      h('label', { for: 'email' }, 'Your Gmail address'), email,
      h('label', { for: 'pass1' }, 'Passphrase (10 characters or more)'), p1,
      h('label', { for: 'pass2' }, 'Repeat passphrase'), p2),
    err, h('div', { class: 'actions' }, btn));
}

function restoreCard() {
  const file = h('input', { type: 'file', id: 'recovery', accept: '.json,application/json' });
  const pass = h('input', { type: 'password', id: 'restorepass', autocomplete: 'current-password' });
  const err = h('div', { class: 'error', role: 'alert' });
  const btn = h('button', { type: 'submit', id: 'restore' }, 'Restore');
  return h('form', { class: 'card', onsubmit: async (ev) => {
    ev.preventDefault();
    err.textContent = '';
    if (!file.files[0]) { err.textContent = 'Choose your recovery file.'; return; }
    btn.disabled = true;
    const res = await send({ type: 'importRecovery', json: await file.files[0].text(), passphrase: pass.value });
    if (res.ok) return render();
    btn.disabled = false;
    err.textContent = res.error;
  } },
    h('h2', {}, 'Or restore an existing key'),
    h('div', { class: 'narrow' },
      h('label', { for: 'recovery' }, 'Recovery file'), file,
      h('label', { for: 'restorepass' }, 'Its passphrase'), pass),
    err, h('div', { class: 'actions' }, btn));
}

function identityCard(s) {
  const note = h('span', { class: 'small muted' });
  const mins = h('input', { type: 'number', id: 'autolock', min: 0, max: 1440, value: s.autoLockMin });
  mins.addEventListener('change', async () => {
    const res = await send({ type: 'setAutoLock', minutes: mins.value });
    if (res.ok) { mins.value = res.autoLockMin; note.textContent = 'Saved.'; }
  });
  return h('section', { class: 'card' },
    h('h2', {}, 'Your key'),
    h('p', {}, s.email, '  ', h('span', { class: 'badge ' + (s.unlocked ? 'ok' : 'none') }, s.unlocked ? 'Unlocked' : 'Locked')),
    h('p', {}, 'Fingerprint: ', fpEl(s.fingerprint)),
    h('p', { class: 'small muted' }, 'Read this fingerprint to your contacts over a call so they can confirm they saved the right key.'),
    s.unlocked ? null : unlockForm(render, 'Unlock to encrypt and decrypt.'),
    h('div', { class: 'actions' },
      h('button', { id: 'export', onclick: async () => {
        const res = await send({ type: 'exportRecovery' });
        if (res.ok) { download(`pqmail-recovery-${s.email}.json`, res.json); note.textContent = 'Recovery file downloaded. It is still protected by your passphrase.'; }
      } }, 'Download recovery file'),
      h('button', { id: 'copykey', onclick: async () => {
        const res = await send({ type: 'myKeyBlock' });
        if (res.ok) { await navigator.clipboard.writeText(res.armored); note.textContent = 'Public key copied.'; }
      } }, 'Copy my public key'),
      s.unlocked ? h('button', { onclick: async () => { await send({ type: 'lock' }); render(); } }, 'Lock now') : null),
    h('div', { class: 'actions' }, h('label', { for: 'autolock', style: 'margin:0' }, 'Lock after idle minutes (0 = only when the browser closes)'), mins),
    h('div', { class: 'actions' }, note));
}

async function contactsCard() {
  const res = await send({ type: 'contacts' });
  const rows = (res.contacts || []).map((c) => {
    const box = h('input', { type: 'checkbox', checked: c.verified, 'aria-label': `Verified: ${c.email}` });
    box.addEventListener('change', () => send({ type: 'setVerified', email: c.email, verified: box.checked }));
    return h('tr', {}, h('td', {}, c.email), h('td', {}, fpEl(c.fingerprint)), h('td', {}, box),
      h('td', {}, h('button', { class: 'danger', onclick: async () => { await send({ type: 'deleteContact', email: c.email }); render(); } }, 'Remove')));
  });
  return h('section', { class: 'card', id: 'contacts' },
    h('h2', {}, 'Contacts'),
    rows.length
      ? h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'Email'), h('th', {}, 'Fingerprint'), h('th', {}, 'Verified'), h('th', {}))), h('tbody', {}, rows))
      : h('p', { class: 'muted' }, 'No contacts yet. When someone emails you their PQMail public key, open the email in Gmail and choose "View public key".'),
    h('p', { class: 'small muted', style: 'margin-top:10px' }, 'Tick "Verified" once you have compared the fingerprint with the person over a call or in person.'));
}

function addContactCard() {
  const email = h('input', { type: 'email', id: 'addemail', placeholder: 'Leave empty to use the address inside the key' });
  const text = h('textarea', { id: 'addkey', placeholder: '-----BEGIN PQMAIL PUBLIC KEY-----', spellcheck: false });
  const err = h('div', { class: 'error', role: 'alert' });
  return h('form', { class: 'card', onsubmit: async (ev) => {
    ev.preventDefault();
    const res = await send({ type: 'addContactFromText', text: text.value, email: email.value });
    if (res.ok) return render();
    err.textContent = res.code === 'different' ? res.error + ' Remove the existing contact first if you are sure.' : res.error;
  } },
    h('h2', {}, 'Add a contact by pasting their key'),
    h('label', { for: 'addkey' }, 'Public key block'), text,
    h('div', { class: 'narrow' }, h('label', { for: 'addemail' }, 'Their email address'), email),
    err, h('div', { class: 'actions' }, h('button', { type: 'submit', id: 'addcontact' }, 'Add contact')));
}

function dangerCard() {
  const box = h('input', { type: 'text', id: 'confirmdelete', placeholder: 'Type DELETE', 'aria-label': 'Type DELETE to confirm' });
  const err = h('div', { class: 'error', role: 'alert' });
  return h('section', { class: 'card' },
    h('h2', {}, 'Delete my key from this browser'),
    h('p', { class: 'muted' }, 'Without a recovery file, mail encrypted to this key can never be read again. Contacts are kept.'),
    h('div', { class: 'row narrow' }, box, h('button', { class: 'danger', onclick: async () => {
      const res = await send({ type: 'deleteIdentity', confirm: box.value });
      if (res.ok) return render();
      err.textContent = res.error;
    } }, 'Delete key')), err);
}

render();
