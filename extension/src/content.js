// Runs inside the Gmail page. It only ever handles ciphertext and public keys:
// writing and reading plaintext happens in extension-owned iframes that the
// Gmail page cannot look into.
import { findBlocks, ANY_BEGIN } from 'pqmail/armor';
import { toB64 } from 'pqmail/bytes';
import { findEmails } from './emails.js';

const send = (msg) => chrome.runtime.sendMessage(msg).catch(() => ({ ok: false, code: 'gone', error: 'PQMail was updated. Reload this tab.' }));
const pending = new Map(); // frame id -> { kind, b64, fromEmail, iframe } or { compose }
let counter = 0;
const newId = () => `pq${Date.now().toString(36)}${(counter++).toString(36)}${Math.random().toString(36).slice(2, 8)}`;

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
}

function button(label, onClick, cls = '') {
  const b = el('button', 'pqmail-btn ' + cls, label);
  b.type = 'button';
  b.addEventListener('click', (ev) => { ev.preventDefault(); ev.stopPropagation(); onClick(b); });
  return b;
}

function toast(text) {
  const t = el('div', 'pqmail-toast', text);
  document.body.appendChild(t);
  setTimeout(() => t.remove(), 5000);
}

// ---------- compose ----------

const COMPOSE_SEL = 'div[contenteditable="true"][role="textbox"], div[contenteditable="true"][g_editable="true"]';

const composeBars = new WeakMap(); // compose body -> its bar

function scanCompose() {
  for (const body of document.querySelectorAll(COMPOSE_SEL)) {
    if (body.closest('.pqmail-ui')) continue;
    if (!body.dataset.pqmailId) body.dataset.pqmailId = newId();
    // Gmail may put other nodes between the two, so do not look at siblings.
    const old = composeBars.get(body);
    if (old && old.parentElement === body.parentElement) continue;
    if (old) old.remove();
    const bar = composeBar(body);
    composeBars.set(body, bar);
    body.parentElement.insertBefore(bar, body);
  }
}

function composeBar(body) {
  const bar = el('div', 'pqmail-ui pqmail-bar');
  bar.append(
    button('🔒 Write encrypted message', () => openEditor(body), 'pqmail-primary'),
    button('Share my public key', () => shareKey(body)),
    el('span', 'pqmail-hint', 'Text typed below is stored by Google unencrypted.'),
  );
  return bar;
}

/** Best-effort read of the To/Cc/Bcc addresses of the compose window that owns `body`. */
function composeRecipients(body) {
  let root = body.parentElement;
  for (let i = 0; i < 14 && root; i++, root = root.parentElement) {
    if (root.querySelector('[name="to"], [name="subjectbox"]')) break;
  }
  if (!root) return [];
  const found = new Set();
  const add = (s) => { for (const m of findEmails(s)) found.add(m); };
  for (const field of root.querySelectorAll('[name="to"], [name="cc"], [name="bcc"]')) {
    if ('value' in field) add(field.value);
    for (const chip of field.querySelectorAll('[data-hovercard-id], [email], [data-email]')) {
      add(chip.getAttribute('data-hovercard-id')); add(chip.getAttribute('email')); add(chip.getAttribute('data-email'));
    }
  }
  return [...found];
}

function openEditor(body) {
  closeOverlay();
  const id = newId();
  const overlay = el('div', 'pqmail-ui pqmail-overlay');
  const frame = el('iframe', 'pqmail-editor-frame');
  frame.src = chrome.runtime.getURL('editor.html') + '#' + encodeURIComponent(JSON.stringify({ id, to: composeRecipients(body) }));
  frame.title = 'PQMail secure editor';
  overlay.appendChild(frame);
  document.body.appendChild(overlay);
  pending.set(id, { compose: body, overlay });
}

function closeOverlay() {
  for (const [id, p] of pending) {
    if (p.overlay) { p.overlay.remove(); pending.delete(id); }
  }
}

/** Put a block of text at the top of a compose body, one line per row. */
function insertIntoCompose(body, lines) {
  const wrap = document.createElement('div');
  lines.forEach((line) => { wrap.append(document.createTextNode(line), document.createElement('br')); });
  body.insertBefore(wrap, body.firstChild);
  body.dispatchEvent(new InputEvent('input', { bubbles: true, inputType: 'insertText' }));
  body.focus();
}

async function shareKey(body) {
  const res = await send({ type: 'myKeyBlock' });
  if (!res.ok) {
    if (res.code === 'noidentity') { toast('Set up PQMail first.'); send({ type: 'openOptions' }); } else toast(res.error);
    return;
  }
  insertIntoCompose(body, [
    'This is my PQMail public key. Save it with the PQMail extension to send me post-quantum encrypted mail.',
    '',
    ...res.armored.split('\n'),
    '',
  ]);
}

// ---------- reading ----------

const SKIP = 'script, style, textarea, [contenteditable="true"], .pqmail-ui';

function messageContainers() {
  const out = new Set();
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, {
    acceptNode: (n) => (n.nodeValue.includes(ANY_BEGIN) ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_SKIP),
  });
  for (let n = walker.nextNode(); n; n = walker.nextNode()) {
    const parent = n.parentElement;
    if (!parent || parent.closest(SKIP)) continue;
    let box = parent.closest('.a3s');
    if (!box) {
      // Not a recognised Gmail body: use the nearest ancestor holding a whole block.
      box = parent;
      for (let i = 0; i < 8 && box.parentElement && !findBlocks(box.innerText).length; i++) box = box.parentElement;
    }
    if (box && box !== document.body) out.add(box);
  }
  return out;
}

function senderOf(box) {
  const msg = box.closest('.adn, .gs, .h7, [data-message-id], [role="listitem"]');
  const who = msg && msg.querySelector('.gD[email], [email]');
  const email = who && who.getAttribute('email');
  return email && email.includes('@') ? email.toLowerCase() : null;
}

const readBars = new Map(); // message body -> { bar, sig }

function removeReadBar(box) {
  const old = readBars.get(box);
  if (!old) return;
  for (const [id, p] of pending) if (p.iframe && old.bar.contains(p.iframe)) pending.delete(id);
  old.bar.remove();
  readBars.delete(box);
}

function scanRead() {
  const boxes = messageContainers();
  // Bodies that left the page or no longer hold a block: do not leave a
  // decrypted message standing above other text.
  for (const box of [...readBars.keys()]) if (!boxes.has(box)) removeReadBar(box);
  for (const box of boxes) {
    const blocks = findBlocks(box.innerText);
    // The whole content, not just its size: messages of equal length are common.
    const sig = blocks.map((b) => b.type + toB64(b.bytes)).join(',');
    const old = readBars.get(box);
    if (old && old.sig === sig && old.bar.parentElement === box.parentElement) continue;
    removeReadBar(box);
    if (!blocks.length) continue;
    const bar = el('div', 'pqmail-ui pqmail-readbar');
    readBars.set(box, { bar, sig });
    const row = el('div', 'pqmail-bar');
    bar.appendChild(row);
    const fromEmail = senderOf(box);
    blocks.forEach((block) => {
      const label = block.type === 'message' ? '🔓 Decrypt message' : '🔑 View public key';
      row.appendChild(button(label, (btn) => toggleViewer(bar, btn, block, fromEmail), 'pqmail-primary'));
    });
    row.appendChild(el('span', 'pqmail-hint', 'Post-quantum encrypted with PQMail'));
    box.parentElement.insertBefore(bar, box);
  }
}

function toggleViewer(bar, btn, block, fromEmail) {
  if (btn._pqFrame) {
    pending.delete(btn._pqId);
    btn._pqFrame.remove();
    btn._pqFrame = null;
    return;
  }
  const id = newId();
  const frame = el('iframe', 'pqmail-viewer-frame');
  frame.src = chrome.runtime.getURL('viewer.html') + '#' + id;
  frame.title = 'PQMail decrypted message';
  pending.set(id, { kind: block.type, b64: toB64(block.bytes), fromEmail, iframe: frame });
  btn._pqFrame = frame;
  btn._pqId = id;
  bar.appendChild(frame);
}

// ---------- messages from the isolated frames (relayed by the background worker) ----------

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id || !msg || typeof msg.type !== 'string' || !msg.type.startsWith('pq:')) return false;
  const p = pending.get(msg.id);
  if (!p) { sendResponse({ ok: false, code: 'unknown', error: 'This panel is no longer active.' }); return false; }
  if (msg.type === 'pq:fetch' && p.iframe) {
    sendResponse({ ok: true, kind: p.kind, b64: p.b64, fromEmail: p.fromEmail });
  } else if (msg.type === 'pq:resize' && p.iframe) {
    p.iframe.style.height = Math.max(80, Math.min(Number(msg.height) || 0, 4000)) + 'px';
    sendResponse({ ok: true });
  } else if (msg.type === 'pq:insert' && p.compose) {
    if (!p.compose.isConnected) { sendResponse({ ok: false, code: 'closed', error: 'The compose window was closed.' }); return false; }
    insertIntoCompose(p.compose, [
      'This message is post-quantum encrypted with PQMail. Open it in Gmail with the PQMail extension to read it.',
      '',
      ...String(msg.armored).split('\n'),
      '',
    ]);
    closeOverlay();
    sendResponse({ ok: true });
  } else if (msg.type === 'pq:close' && p.overlay) {
    closeOverlay();
    sendResponse({ ok: true });
  } else {
    sendResponse({ ok: false, code: 'bad', error: 'Unexpected request.' });
  }
  return false;
});

// ---------- keep up with Gmail's constantly changing page ----------

let timer = null;
function scan() {
  timer = null;
  try { scanCompose(); scanRead(); } catch (e) { console.warn('PQMail scan failed', e); }
}
new MutationObserver(() => { if (!timer) timer = setTimeout(scan, 250); })
  .observe(document.documentElement, { childList: true, subtree: true, characterData: true });
scan();
