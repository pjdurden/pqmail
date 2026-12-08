// Shared helpers for the extension's own pages (popup, settings, editor, viewer).
export const send = (msg) => chrome.runtime.sendMessage(msg);

/** Tiny DOM builder: h('div', { class: 'x', onclick: fn }, 'text', childEl) */
export function h(tag, attrs = {}, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (k === 'class') e.className = v;
    else if (k in e && k !== 'list') e[k] = v;
    else e.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat()) if (c != null && c !== false) e.append(c);
  return e;
}

export function clear(node) { node.replaceChildren(); return node; }

/** A passphrase prompt. Calls onUnlocked() once the background worker accepts it. */
export function unlockForm(onUnlocked, label = 'Enter your PQMail passphrase to continue.') {
  const input = h('input', { type: 'password', placeholder: 'Passphrase', autocomplete: 'current-password', 'aria-label': 'Passphrase' });
  const err = h('div', { class: 'error', role: 'alert' });
  const btn = h('button', { class: 'primary', type: 'submit' }, 'Unlock');
  const form = h('form', { class: 'unlock', onsubmit: async (ev) => {
    ev.preventDefault();
    btn.disabled = true; btn.textContent = 'Unlocking…'; err.textContent = '';
    const res = await send({ type: 'unlock', passphrase: input.value });
    if (res.ok) { onUnlocked(); return; }
    btn.disabled = false; btn.textContent = 'Unlock';
    err.textContent = res.error; input.select();
  } }, h('p', {}, label), h('div', { class: 'row' }, input, btn), err);
  setTimeout(() => input.focus(), 0);
  return form;
}

export function setupNeeded() {
  return h('div', { class: 'notice' },
    h('p', {}, 'PQMail is not set up on this browser yet.'),
    h('button', { class: 'primary', onclick: () => send({ type: 'openOptions' }) }, 'Set up PQMail'));
}

export const fpEl = (fp) => h('code', { class: 'fp' }, fp);
