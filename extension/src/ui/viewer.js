// Isolated frame that shows decrypted mail and incoming public keys.
// It lives on the extension's origin, so the Gmail page cannot read it.
import { send, h, clear, unlockForm, setupNeeded, fpEl } from './common.js';

const app = document.getElementById('app');
const id = location.hash.slice(1);
let data = null;

new ResizeObserver(() => send({ type: 'frameResize', id, height: document.documentElement.scrollHeight + 2 }))
  .observe(document.body);

const errorBox = (text) => h('div', { class: 'banner bad', role: 'alert' }, h('p', {}, text));

async function render() {
  clear(app);
  if (!data) {
    data = await send({ type: 'frameFetch', id });
    if (!data.ok) { app.append(errorBox(data.error)); return; }
  }
  const status = await send({ type: 'status' });
  if (!status.hasIdentity) { app.append(setupNeeded()); return; }
  if (data.kind === 'key') return renderKey();
  if (!status.unlocked) { app.append(unlockForm(render, 'Enter your PQMail passphrase to decrypt this message.')); return; }
  return renderMessage();
}

async function renderMessage() {
  const res = await send({ type: 'decrypt', b64: data.b64, fromEmail: data.fromEmail });
  if (!res.ok) {
    if (res.code === 'locked') { app.append(unlockForm(render)); return; }
    app.append(errorBox(res.error));
    return;
  }
  const s = res.sender;
  const fpLine = h('p', { class: 'small muted' }, 'Key fingerprint: ', fpEl(s.fingerprint));
  let banner;
  if (s.trust === 'self') {
    banner = h('div', { class: 'banner ok' }, h('p', {}, 'You sent this message.'));
  } else if (s.trust === 'verified') {
    banner = h('div', { class: 'banner ok' }, h('p', {}, `Signed by ${s.email} (verified key).`));
  } else if (s.trust === 'known') {
    banner = h('div', { class: 'banner' }, h('p', {}, `Signed by ${s.email}. You saved this key but have not verified it.`), fpLine);
  } else if (s.trust === 'changed') {
    banner = h('div', { class: 'banner bad' },
      h('p', {}, `Warning: this message is signed with a different key from the one you saved for ${s.email}. `
        + 'They may have reinstalled PQMail, or someone may be impersonating them. Check with them another way before trusting it.'),
      fpLine, saveButton(res.senderBundle, s.email, true));
  } else {
    banner = h('div', { class: 'banner warn' },
      h('p', {}, `Signed by a key you have not saved. It claims to belong to ${s.claimedEmail || 'an unnamed sender'}.`),
      fpLine, saveButton(res.senderBundle, s.email, false));
  }
  if (s.addressDiffers) {
    banner.append(h('p', { class: 'small' }, `Note: this email came from ${data.fromEmail}, but the key is saved under ${s.email}.`));
  }
  app.append(banner,
    h('div', { class: 'meta small muted' }, 'Encrypted on ' + new Date(res.timestamp).toLocaleString()),
    h('pre', { class: 'body', id: 'plaintext' }, res.text));
}

function saveButton(b64, email, replace) {
  const out = h('span', { class: 'small' });
  const btn = h('button', { class: replace ? 'danger' : 'primary', onclick: async () => {
    btn.disabled = true;
    const res = await send({ type: 'saveContact', b64, email, replace });
    if (res.ok) { btn.remove(); out.textContent = `Saved for ${email}. Compare the fingerprint with them before relying on it.`; }
    else { btn.disabled = false; out.textContent = res.error; }
  } }, replace ? `Replace the saved key for ${email}` : `Save this key for ${email}`);
  return h('p', {}, btn, ' ', out);
}

async function renderKey() {
  const res = await send({ type: 'inspectKey', b64: data.b64, fromEmail: data.fromEmail });
  if (!res.ok) { app.append(errorBox(res.error)); return; }
  const fpLine = h('p', {}, 'Fingerprint: ', fpEl(res.fingerprint));
  if (res.isSelf) {
    app.append(h('div', { class: 'banner ok' }, h('p', {}, 'This is your own public key.'), fpLine));
    return;
  }
  const mismatch = res.fromEmail && res.claimedEmail && res.fromEmail !== res.claimedEmail
    ? h('p', { class: 'small' }, `Note: the key says it belongs to ${res.claimedEmail}, but this email came from ${res.fromEmail}. It will be saved for ${res.targetEmail}.`)
    : null;
  if (res.state === 'same') {
    app.append(h('div', { class: 'banner ok' },
      h('p', {}, `You already saved this key for ${res.targetEmail}${res.verified ? ' (verified).' : ', not yet verified.'}`), fpLine));
  } else if (res.state === 'different') {
    app.append(h('div', { class: 'banner bad' },
      h('p', {}, `Warning: you already saved a different key for ${res.targetEmail}. Only replace it if they confirm the new fingerprint another way.`),
      h('p', { class: 'small' }, 'Saved key: ', fpEl(res.existingFingerprint)),
      h('p', { class: 'small' }, 'This key: ', fpEl(res.fingerprint)),
      mismatch, saveButton(data.b64, res.targetEmail, true)));
  } else {
    app.append(h('div', { class: 'banner' },
      h('p', {}, `PQMail public key for ${res.targetEmail}.`), fpLine, mismatch,
      saveButton(data.b64, res.targetEmail, false)));
  }
}

render();
