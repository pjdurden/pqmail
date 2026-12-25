// End-to-end test: two browser profiles (Alice and Bob) with the built extension,
// exchanging a key and an encrypted message through a mock Gmail page.
import { chromium } from 'playwright';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const EXT = resolve('dist');
const MOCK = await readFile(new URL('./mock-gmail.html', import.meta.url), 'utf8');
const GMAIL = 'https://mail.google.com/mail/u/0/';
const SHOTS = new URL('./shots/', import.meta.url).pathname;
const dirs = [], contexts = [];
const step = (s) => console.log('✔ ' + s);

async function profile(name) {
  const dir = await mkdtemp(join(tmpdir(), `pqmail-${name}-`));
  dirs.push(dir);
  const ctx = await chromium.launchPersistentContext(dir, {
    channel: 'chromium', headless: true, viewport: { width: 1100, height: 800 }, acceptDownloads: true,
    args: [`--disable-extensions-except=${EXT}`, `--load-extension=${EXT}`],
  });
  // A stricter page policy than a plain page, to catch anything Gmail-like policies would block.
  await ctx.route('https://mail.google.com/**', (route) => route.fulfill({
    contentType: 'text/html', body: MOCK,
    headers: { 'content-security-policy': "require-trusted-types-for 'script'; frame-src 'self'; object-src 'none'" },
  }));
  contexts.push(ctx);
  const sw = ctx.serviceWorkers()[0] || await ctx.waitForEvent('serviceworker');
  const extId = new URL(sw.url()).host;
  const errors = [];
  ctx.on('weberror', (e) => errors.push(String(e.error())));
  return { name, ctx, extId, errors, url: (p) => `chrome-extension://${extId}/${p}` };
}

async function setup(p, email, pass) {
  const page = await p.ctx.newPage();
  await page.goto(p.url('options.html'));
  await page.fill('#email', email);
  await page.fill('#pass1', pass);
  await page.fill('#pass2', pass);
  await page.click('#create');
  await page.waitForSelector('#export');
  const fp = await page.locator('.fp').first().innerText();
  assert.match(fp, /^([0-9A-F]{4} ){7}[0-9A-F]{4}$/);
  return { page, fp };
}

async function gmail(p, recipients = []) {
  const page = await p.ctx.newPage();
  page.on('console', (m) => { if (m.type() === 'error') p.errors.push(m.text()); });
  await page.goto(GMAIL);
  await page.evaluate((r) => window.setRecipients(r), recipients);
  await page.waitForSelector('.pqmail-bar');
  return page;
}

const viewer = (page, i = 0) => page.frameLocator('.pqmail-viewer-frame').nth(i);

try {
  const alice = await profile('alice'), bob = await profile('bob');
  const a = await setup(alice, 'alice@gmail.com', 'alice passphrase 1');
  const b = await setup(bob, 'Bob@Gmail.com', 'bob passphrase 22');
  assert.notEqual(a.fp, b.fp);
  step('both profiles created a key');

  // --- Alice shares her public key ---
  const aMail = await gmail(alice, ['bob@gmail.com']);
  await aMail.getByRole('button', { name: 'Share my public key' }).click();
  await aMail.waitForFunction(() => window.composeText().includes('-----END PQMAIL PUBLIC KEY-----'));
  const keyText = await aMail.evaluate(() => window.composeText());
  assert.ok(await aMail.evaluate(() => window.inputEvents) > 0, 'compose got an input event');
  step('share-key button inserted a key block');

  // --- Bob receives it and saves it ---
  const bMail = await gmail(bob, ['alice@gmail.com']);
  await bMail.evaluate((t) => window.addMessage('alice@gmail.com', t), keyText);
  await bMail.getByRole('button', { name: /View public key/ }).click();
  await viewer(bMail).getByText('PQMail public key for alice@gmail.com').waitFor();
  assert.equal(await viewer(bMail).locator('.fp').first().innerText(), a.fp);
  await viewer(bMail).getByRole('button', { name: /Save this key/ }).click();
  await viewer(bMail).getByText(/Saved for alice@gmail.com/).waitFor();
  step('recipient saved the key and saw the right fingerprint');

  // --- Bob writes an encrypted message in the isolated editor ---
  const SECRET = 'Top secret: the launch is on Friday.\nSecond line with ünïcode ✓';
  await bMail.getByRole('button', { name: /Write encrypted message/ }).click();
  const editor = bMail.frameLocator('.pqmail-editor-frame');
  await editor.locator('#to').waitFor();
  assert.equal(await editor.locator('#to').inputValue(), 'alice@gmail.com');
  await editor.getByText('alice@gmail.com: key saved, not verified').waitFor();
  await editor.locator('#text').fill(SECRET);
  await bMail.screenshot({ path: SHOTS + 'editor.png' });
  await editor.locator('#encrypt').click();
  await bMail.waitForSelector('.pqmail-overlay', { state: 'detached' });
  const msgText = await bMail.evaluate(() => window.composeText());
  assert.match(msgText, /-----BEGIN PQMAIL MESSAGE-----[\s\S]+-----END PQMAIL MESSAGE-----/);
  assert.ok(!(await bMail.content()).includes('Top secret'), 'plaintext never entered the Gmail page');
  await bMail.screenshot({ path: SHOTS + 'compose-after.png' });
  step('message encrypted; only ciphertext is in the Gmail page');

  // --- Alice decrypts it ---
  await aMail.evaluate((t) => window.addMessage('bob@gmail.com', t), msgText);
  await aMail.getByRole('button', { name: /Decrypt message/ }).click();
  await viewer(aMail).locator('#plaintext').waitFor();
  assert.equal(await viewer(aMail).locator('#plaintext').innerText(), SECRET);
  await viewer(aMail).getByText(/Signed by a key you have not saved. It claims to belong to bob@gmail.com/).waitFor();
  assert.equal(await viewer(aMail).locator('.fp').first().innerText(), b.fp);
  assert.ok(!(await aMail.content()).includes('Top secret'), 'decrypted text stays out of the Gmail page');
  await aMail.screenshot({ path: SHOTS + 'decrypted.png' });
  await viewer(aMail).getByRole('button', { name: /Save this key for bob@gmail.com/ }).click();
  await viewer(aMail).getByText(/Saved for bob@gmail.com/).waitFor();
  const frameH = await aMail.locator('.pqmail-viewer-frame').first().evaluate((f) => f.getBoundingClientRect().height);
  assert.ok(frameH > 120, 'viewer frame resized to fit: ' + frameH);
  step('recipient decrypted, saw the signer, saved their key');

  // --- Bob can read his own sent message ---
  await bMail.evaluate((t) => window.addMessage('bob@gmail.com', t), msgText);
  await bMail.getByRole('button', { name: /Decrypt message/ }).click();
  await viewer(bMail, 1).getByText('You sent this message.').waitFor();
  step('sender can read their own sent message');

  // --- Mark verified in settings, quoted reply still decrypts, shows verified ---
  await a.page.reload();
  await a.page.getByLabel('Verified: bob@gmail.com').check();
  const quoted = 'On Tue, Bob wrote:\n' + msgText.split('\n').map((l) => '> ' + l).join('\n');
  const aMail2 = await gmail(alice);
  await aMail2.evaluate((t) => window.addMessage('bob@gmail.com', t), quoted);
  await aMail2.getByRole('button', { name: /Decrypt message/ }).click();
  await viewer(aMail2).getByText('Signed by bob@gmail.com (verified key).').waitFor();
  assert.equal(await viewer(aMail2).locator('#plaintext').innerText(), SECRET);
  step('quoted copy decrypts and shows the verified signer');

  // --- Tampered message is rejected ---
  const lines = msgText.split('\n');
  const mid = lines.findIndex((l) => l.includes('BEGIN PQMAIL MESSAGE')) + 40;
  lines[mid] = (lines[mid][0] === 'A' ? 'B' : 'A') + lines[mid].slice(1);
  await aMail2.evaluate((t) => window.addMessage('bob@gmail.com', t), lines.join('\n'));
  await aMail2.getByRole('button', { name: /Decrypt message/ }).nth(1).click();
  await viewer(aMail2, 1).getByText(/damaged or was altered|signature on this message is invalid|malformed/).waitFor();
  step('tampered message rejected');

  // --- Locking: decrypt asks for the passphrase, wrong one refused ---
  const pop = await alice.ctx.newPage();
  await pop.goto(alice.url('popup.html'));
  await pop.getByRole('button', { name: 'Lock now' }).click();
  await pop.getByText('Locked', { exact: true }).waitFor();
  const aMail3 = await gmail(alice, ['carol@example.com']);
  await aMail3.evaluate((t) => window.addMessage('bob@gmail.com', t), msgText);
  await aMail3.getByRole('button', { name: /Decrypt message/ }).click();
  const v3 = viewer(aMail3);
  await v3.getByPlaceholder('Passphrase').fill('wrong passphrase');
  await v3.getByRole('button', { name: 'Unlock' }).click();
  await v3.getByText('Wrong passphrase.').waitFor();
  await v3.getByPlaceholder('Passphrase').fill('alice passphrase 1');
  await v3.getByRole('button', { name: 'Unlock' }).click();
  await v3.locator('#plaintext').waitFor();
  step('locked state prompts for passphrase; wrong passphrase refused');

  // --- No key for a recipient: refused with a clear message ---
  await aMail3.getByRole('button', { name: /Write encrypted message/ }).click();
  const ed3 = aMail3.frameLocator('.pqmail-editor-frame');
  await ed3.getByText('carol@example.com: no key saved').waitFor();
  await ed3.locator('#text').fill('hello');
  await ed3.locator('#encrypt').click();
  await ed3.getByText('No saved key for: carol@example.com').waitFor();
  await ed3.locator('#cancel').click();
  await ed3.getByRole('button', { name: 'Discard message?' }).click();
  await aMail3.waitForSelector('.pqmail-overlay', { state: 'detached' });
  assert.ok(!(await aMail3.evaluate(() => window.composeText())).includes('PQMAIL'));
  step('missing recipient key refused; cancel discards');

  // --- A different key arriving for a saved address triggers a warning ---
  const mallory = await profile('mallory');
  const m = await setup(mallory, 'bob@gmail.com', 'mallory passphrase');
  const mMail = await gmail(mallory);
  await mMail.getByRole('button', { name: 'Share my public key' }).click();
  await mMail.waitForFunction(() => window.composeText().includes('-----END PQMAIL PUBLIC KEY-----'));
  const fakeKey = await mMail.evaluate(() => window.composeText());
  await aMail3.evaluate((t) => window.addMessage('bob@gmail.com', t), fakeKey);
  await aMail3.getByRole('button', { name: /View public key/ }).click();
  await viewer(aMail3, 1).getByText(/you already saved a different key for bob@gmail.com/).waitFor();
  await aMail3.screenshot({ path: SHOTS + 'key-changed.png', fullPage: true });
  step('changed key for a saved contact shows a warning');

  // --- Gmail rebuilds its page all the time: the buttons must follow ---
  const aMail4 = await gmail(alice, ["o'brien@example.com", 'bob@gmail.com']);
  // A node put between our bar and the compose body must not add a second bar.
  await aMail4.evaluate(() => { const b = document.querySelector('[contenteditable="true"]'); b.parentElement.insertBefore(document.createElement('span'), b); });
  await aMail4.waitForTimeout(700);
  assert.equal(await aMail4.locator('.pqmail-ui.pqmail-bar').count(), 1, 'one bar per compose window');
  step('compose bar is not duplicated when the page changes around it');

  // An address with an apostrophe is taken over whole.
  await aMail4.getByRole('button', { name: /Write encrypted message/ }).click();
  const ed4 = aMail4.frameLocator('.pqmail-editor-frame');
  await ed4.locator('#to').waitFor();
  assert.equal(await ed4.locator('#to').inputValue(), "o'brien@example.com, bob@gmail.com");
  // Addresses pasted with names, as mail programs copy them.
  await ed4.locator('#to').fill('"Bob B." <Bob@Gmail.com>, Alice <alice@gmail.com>');
  await ed4.getByText('alice@gmail.com: you').waitFor();
  await ed4.getByText('bob@gmail.com: verified key').waitFor();
  assert.equal(await ed4.locator('#app .badge').count(), 2, 'names are not taken for addresses');
  const SECOND = 'Second message, same length as the first?';
  await ed4.locator('#text').fill(SECOND);
  await ed4.locator('#encrypt').click();
  await aMail4.waitForSelector('.pqmail-overlay', { state: 'detached' });
  const secondText = await aMail4.evaluate(() => window.composeText());
  step('recipient addresses are read correctly');

  // The same message body element now shows another message of the same size.
  await aMail4.evaluate(() => window.clearCompose());
  await aMail4.getByRole('button', { name: /Write encrypted message/ }).click();
  await ed4.locator('#to').fill('alice@gmail.com, bob@gmail.com');
  await ed4.locator('#text').fill(SECOND.replace('Second', 'Third!'));
  await ed4.locator('#encrypt').click();
  await aMail4.waitForSelector('.pqmail-overlay', { state: 'detached' });
  const thirdText = await aMail4.evaluate(() => window.composeText());
  assert.equal(secondText.trim().length, thirdText.trim().length);
  await aMail4.evaluate((t) => window.addMessage('alice@gmail.com', t), secondText);
  await aMail4.getByRole('button', { name: /Decrypt message/ }).click();
  await viewer(aMail4).getByText(SECOND).waitFor();
  await aMail4.evaluate((t) => {
    const box = document.querySelector('.a3s'); box.replaceChildren();
    for (const line of t.split('\n')) { const d = document.createElement('div'); d.textContent = line; box.append(d); }
  }, thirdText);
  await aMail4.waitForTimeout(700);
  assert.equal(await aMail4.locator('.pqmail-readbar').count(), 1);
  assert.equal(await aMail4.locator('.pqmail-viewer-frame').count(), 0, 'the old plaintext is not left above another message');
  await aMail4.getByRole('button', { name: /Decrypt message/ }).click();
  await viewer(aMail4).getByText(SECOND.replace('Second', 'Third!')).waitFor();
  step('a changed message gets a new button');

  // Key and message in one mail, with parts of it folded away.
  await aMail4.evaluate(({ k, m }) => {
    window.addMessage('bob@gmail.com', k + '\n' + m);
    window.addMessage('bob@gmail.com', m);
    document.querySelectorAll('.a3s')[2].style.display = 'none';
  }, { k: keyText, m: msgText });
  await aMail4.locator('.pqmail-readbar').nth(2).waitFor();
  assert.deepEqual(await aMail4.locator('.pqmail-readbar').nth(1).getByRole('button').allInnerTexts(), ['🔑 View public key', '🔓 Decrypt message']);
  assert.equal(await aMail4.locator('.pqmail-readbar').nth(2).getByRole('button').count(), 1);
  step('several blocks and hidden messages get the right buttons');

  await aMail4.evaluate(() => { document.querySelector('.a3s').textContent = 'just text now'; });
  await aMail4.waitForTimeout(700);
  assert.equal(await aMail4.locator('.pqmail-readbar').count(), 2);
  assert.equal(await aMail4.locator('.pqmail-viewer-frame').count(), 0);
  step('the panel goes away with its message');

  // Two contacts saved at the same moment are both kept.
  const both = await alice.ctx.newPage();
  await both.goto(alice.url('options.html'));
  await both.evaluate((k) => Promise.all(['p1@example.com', 'p2@example.com', 'p3@example.com'].map((email) => chrome.runtime.sendMessage({ type: 'addContactFromText', text: k, email }))), fakeKey);
  await both.reload();
  await both.getByText('p3@example.com').waitFor();
  assert.equal(await both.getByText(/^p[123]@example.com$/).count(), 3);
  step('contacts saved at once are all kept');

  // --- Recovery file restores the same key on a fresh profile ---
  const [dl] = await Promise.all([b.page.waitForEvent('download'), b.page.click('#export')]);
  const recPath = join(dirs[1], 'recovery.json');
  await dl.saveAs(recPath);
  assert.ok(!(await readFile(recPath, 'utf8')).includes('passphrase'));
  const bob2 = await profile('bob2');
  const r = await bob2.ctx.newPage();
  await r.goto(bob2.url('options.html'));
  await r.setInputFiles('#recovery', recPath);
  await r.fill('#restorepass', 'bob passphrase 22');
  await r.click('#restore');
  await r.waitForSelector('#export');
  assert.equal(await r.locator('.fp').first().innerText(), b.fp);
  await a.page.reload();
  await a.page.screenshot({ path: SHOTS + 'options.png', fullPage: true });
  step('recovery file restores the same key');

  for (const p of [alice, bob, mallory, bob2]) {
    assert.deepEqual(p.errors, [], `${p.name} page errors`);
    await p.ctx.close();
  }
  console.log('\nAll end-to-end checks passed.');
} finally {
  for (const c of contexts) await c.close().catch(() => {});
  for (const d of dirs) await rm(d, { recursive: true, force: true }).catch(() => {});
}
