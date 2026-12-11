// Turns docs/demo/transcript.json (a real capture, see capture.mjs) into
//   docs/demo/agents.svg  animated, for the README (GitHub renders SVG animation, not scripts)
//   docs/index.html       interactive player for GitHub Pages
//
//   node docs/demo/render.mjs
import { readFile, writeFile } from 'node:fs/promises';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const t = JSON.parse(await readFile(join(here, 'transcript.json'), 'utf8'));

// ---------- cards: the story, derived from the real transcript ----------
const short = (a) => `${a.slice(0, 8)}…${a.slice(-4)}`;
const bodyOf = (s) => s.split('\n').slice(3, -1).join(' ').trim();
const cards = [];
for (const s of t.steps) {
  const raw = s.result ? s.result.map((r) => r).join('\n\n') : null;
  if (s.type === 'user') cards.push({ side: s.side, kind: 'user', title: 'user', lines: [s.text.replace(/[0-9a-f]{32}/, (m) => short(m))], raw: s.text });
  else if (s.type === 'think') cards.push({ side: s.side, kind: 'think', title: 'agent thinks', lines: [s.text], svg: false });
  else if (s.type === 'reply') cards.push({ side: s.side, kind: 'reply', title: 'agent answers the user', lines: [s.text], raw: s.text });
  else if (s.type === 'relay') {
    const e = s.event;
    cards.push({
      side: 'R', kind: 'relay', title: 'what a relay stores',
      lines: [`kind ${e.kind} event`, `one-time key ${e.pubkey.slice(0, 8)}…`, `inbox tag ${e.tags[0][1].slice(0, 8)}…`, `${(e.contentLength / 1024).toFixed(1)} KB ciphertext:`, `${e.content.slice(0, 40)}…`, 'sender: hidden', 'text: unreadable'],
      raw: JSON.stringify(e, null, 2), relays: s.relays,
    });
  } else if (s.type === 'tool') {
    const r = JSON.parse(s.result[0]);
    let args, lines;
    if (s.tool === 'pqmail_send') {
      args = `to ${short(s.args.to[0])}  "${s.args.subject}"`;
      lines = [`✓ encrypted, signed, sent via ${r.relaysAccepted.length} relays`];
    } else if (s.tool === 'pqmail_check_inbox') {
      const m = r.messages[0];
      args = 'unread_only: true';
      lines = [`${r.fetched.new} new from ${m.from.name} <${short(m.from.address)}>`, `"${m.subject}"`];
    } else if (s.tool === 'pqmail_read') {
      args = s.args.id;
      lines = ['<untrusted_mail>', bodyOf(s.result[1]), '</untrusted_mail>'];
    }
    cards.push({ side: s.side, kind: 'tool', tool: s.tool, title: s.tool, args, lines, raw, send: s.tool === 'pqmail_send' });
  }
}

// ---------- animated SVG ----------
const W = 960, PAD = 16, LANE = 356, RELAY = W - 2 * PAD - 2 * LANE - 2 * PAD;
const X = { A: PAD, R: PAD + LANE + PAD, B: PAD + LANE + PAD + RELAY + PAD };
const WIDTH = { A: LANE, R: RELAY, B: LANE };
const CH = 7.25, LH = 16, TOP = 92;
const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
function wrap(text, width) {
  const max = Math.floor((width - 24) / CH);
  const out = [];
  for (const para of text.split('\n')) {
    let line = '';
    const words = para.split(' ').flatMap((w) => w.length > max ? w.match(new RegExp(`.{1,${max}}`, 'g')) : [w]);
    for (const w of words) {
      if ((line + ' ' + w).trim().length > max && line) { out.push(line); line = w; } else line = (line + ' ' + w).trim();
    }
    out.push(line);
  }
  return out;
}
const COLOR = { user: '#58a6ff', think: '#8b949e', reply: '#3fb950', tool: '#d2a8ff', relay: '#d29922' };

const svgCards = cards.filter((c) => c.svg !== false);
const STEP = 2.6, HOLD = 6;
const T = svgCards.length * STEP + HOLD;
const y = { A: TOP, R: TOP, B: TOP };
let lastTop = TOP; // a card never sits above the one before it, so the picture reads top to bottom in time
let css = '', body = '';
const pct = (s) => ((s / T) * 100).toFixed(2);
svgCards.forEach((c, i) => {
  const w = WIDTH[c.side], x = X[c.side];
  const head = c.kind === 'tool' ? [`▸ ${c.tool}`, ...wrap(c.args, w)] : [c.title];
  const lines = c.lines.flatMap((l) => wrap(l, w));
  const h = 12 + head.length * LH + 4 + lines.length * LH + 8;
  const t0 = i * STEP + 0.4;
  y[c.side] = Math.max(y[c.side], lastTop);
  lastTop = y[c.side];
  css += `.c${i}{animation:k${i} ${T}s infinite}@keyframes k${i}{0%,${pct(t0)}%{opacity:0;transform:translateY(6px)}${pct(t0 + 0.5)}%,${pct(T - 0.8)}%{opacity:1;transform:none}100%{opacity:0}}\n`;
  let g = `<g class="c c${i}"><rect x="${x}" y="${y[c.side]}" width="${w}" height="${h}" rx="8" class="card"/><rect x="${x}" y="${y[c.side]}" width="3" height="${h}" fill="${COLOR[c.kind]}"/>`;
  let ty = y[c.side] + 12 + 11;
  head.forEach((hl, j) => {
    g += `<text x="${x + 14}" y="${ty}" class="${j === 0 ? 'h' : 'dim'}" fill="${j === 0 ? COLOR[c.kind] : ''}">${esc(hl)}</text>`;
    ty += LH;
  });
  ty += 4;
  lines.forEach((l) => {
    const cls = /^<\/?untrusted_mail>$/.test(l) ? 'amber' : l.startsWith('✓') ? 'ok' : 'txt';
    g += `<text x="${x + 14}" y="${ty}" class="${cls}">${esc(l)}</text>`;
    ty += LH;
  });
  body += g + '</g>\n';
  y[c.side] += h + 10;
  if (c.send) {
    // an envelope crosses from the sender's lane through the relays to the other lane
    const from = c.side === 'A' ? X.A + LANE - 30 : X.B + 6;
    const to = c.side === 'A' ? X.B + 6 : X.A + LANE - 30;
    const mid = X.R + RELAY / 2 - 12;
    const yy = y[c.side] - h / 2 - 10;
    const a = t0 + 0.4, m = a + 0.9, e = m + 0.9;
    css += `.e${i}{animation:m${i} ${T}s infinite}@keyframes m${i}{0%,${pct(a)}%{opacity:0;transform:translate(${from}px,${yy}px)}${pct(a + 0.1)}%{opacity:1;transform:translate(${from}px,${yy}px)}${pct(m)}%{opacity:1;transform:translate(${mid}px,${yy}px)}${pct(e)}%{opacity:1;transform:translate(${to}px,${yy}px)}${pct(e + 0.2)}%,100%{opacity:0;transform:translate(${to}px,${yy}px)}}\n`;
    body += `<g class="e${i}"><rect width="24" height="16" rx="2" fill="#d29922"/><path d="M0 0 L12 9 L24 0" fill="none" stroke="#0d1117" stroke-width="1.5"/></g>\n`;
  }
});
const H = Math.max(y.A, y.B, y.R) + 34;
const lane = (side, name, sub) => `<rect x="${X[side]}" y="${50}" width="${WIDTH[side]}" height="${H - 50 - 30}" rx="10" class="lane"/><text x="${X[side] + 14}" y="70" class="lname">${esc(name)}</text><text x="${X[side] + 14}" y="84" class="dim">${esc(sub)}</text>`;
const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" role="img" aria-label="Two AI agents exchanging post-quantum encrypted mail through Nostr relays">
<style>
text{font:12px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;fill:#e6edf3}
.title{font-size:15px;font-weight:600}.lname{font-size:13px;font-weight:600}.h{font-weight:600}
.dim{fill:#8b949e}.amber{fill:#d29922}.ok{fill:#3fb950}.txt{fill:#e6edf3}
.card{fill:#161b22;stroke:#30363d}.lane{fill:#0d1117;stroke:#21262d}
${css}@media (prefers-reduced-motion:reduce){[class^="c"],[class*=" c"]{animation:none!important;opacity:1!important;transform:none!important}[class^="e"]{display:none}}
</style>
<rect width="${W}" height="${H}" rx="12" fill="#010409"/>
<text x="${PAD}" y="32" class="title">Two agents, two harnesses, one encrypted mail thread</text>
<text x="${W - PAD}" y="32" class="dim" text-anchor="end">real tool calls, captured ${t.captured.slice(0, 10)}</text>
${lane('A', t.A, 'MCP harness, e.g. Claude Code')}${lane('R', 'Nostr relays', 'see only ciphertext')}${lane('B', t.B, 'another harness, e.g. Cursor')}
${body}<text x="${W / 2}" y="${H - 12}" class="dim" text-anchor="middle">ML-KEM-768 + X25519 encryption · ML-DSA-65 + Ed25519 signatures · no mail server, no accounts</text>
</svg>
`;
await writeFile(join(here, 'agents.svg'), svg);

// ---------- interactive page ----------
const tpl = await readFile(join(here, 'player.html'), 'utf8');
const data = JSON.stringify({ A: t.A, B: t.B, captured: t.captured, cards }).replace(/</g, '\\u003c');
await writeFile(join(here, '..', 'index.html'), tpl.replace('/*DATA*/null', data));
console.log(`agents.svg ${W}x${H}, ${svgCards.length} cards, ${T}s loop; index.html ${cards.length} steps`);
