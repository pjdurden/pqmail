import { send, h, clear, unlockForm, setupNeeded, fpEl } from './common.js';

const app = document.getElementById('app');

async function render() {
  clear(app);
  const s = await send({ type: 'status' });
  app.append(h('h1', {}, 'PQMail'));
  if (!s.hasIdentity) { app.append(setupNeeded()); return; }
  app.append(h('p', { class: 'muted' }, s.email), h('p', { class: 'small' }, 'Your fingerprint: ', h('br'), fpEl(s.fingerprint)));
  if (s.unlocked) {
    app.append(h('p', {}, h('span', { class: 'badge ok' }, 'Unlocked'),
      h('span', { class: 'small muted' }, s.autoLockMin ? `  locks after ${s.autoLockMin} min idle` : '')));
  } else {
    app.append(h('p', {}, h('span', { class: 'badge none' }, 'Locked')), unlockForm(render, 'Unlock to encrypt and decrypt.'));
  }
  app.append(h('div', { class: 'foot' },
    s.unlocked ? h('button', { onclick: async () => { await send({ type: 'lock' }); render(); } }, 'Lock now') : null,
    h('button', { onclick: () => send({ type: 'openOptions' }) }, 'Settings and contacts')));
}

render();
