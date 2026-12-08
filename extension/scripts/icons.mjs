import { chromium } from 'playwright';
const out = new URL('../static/icons', import.meta.url).pathname;
const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128"><rect width="128" height="128" rx="28" fill="#0b57d0"/><path d="M44 58V44a20 20 0 0 1 40 0v14" fill="none" stroke="#fff" stroke-width="10" stroke-linecap="round"/><rect x="32" y="56" width="64" height="48" rx="10" fill="#fff"/><circle cx="64" cy="76" r="7" fill="#0b57d0"/><rect x="61" y="78" width="6" height="14" rx="3" fill="#0b57d0"/></svg>`;
const b = await chromium.launch();
for (const s of [16, 48, 128]) {
  const p = await b.newPage({ viewport: { width: s, height: s }, deviceScaleFactor: 1 });
  await p.setContent(`<body style="margin:0;background:transparent">${svg}</body>`);
  await p.screenshot({ path: `${out}/${s}.png`, omitBackground: true });
}
await b.close();
