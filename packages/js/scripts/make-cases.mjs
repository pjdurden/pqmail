// Writes vectors/v1-cases.json: edge cases and invalid input that every
// implementation must treat the same way. See vectors/README.md for the layout.
import { writeFile, readFile } from 'node:fs/promises';
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { xchacha20poly1305, chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { randomBytes } from '@noble/hashes/utils.js';
import * as P from '../src/index.js';
import { Writer, concat, fromB64, toB64, utf8 } from '../src/bytes.js';

const fixed = JSON.parse(await readFile(new URL('../../../vectors/v1-js.json', import.meta.url), 'utf8'));
const masters = {
  alice: fixed.identities.alice.master,
  bob: fixed.identities.bob.master,
  carol: toB64(new Uint8Array(32).fill(7)),
};
const id = Object.fromEntries(Object.entries(masters).map(([n, m]) => [n, P.identityFromMaster(fromB64(m), `${n}@example.com`)]));
const { alice, bob, carol } = id;
const TS = 1796760000000;

// ---------- builders that, unlike the library, can also produce invalid messages ----------

/** Signed payload. Every part can be overridden, before or after signing. */
function inner({ sender = alice, to = [alice, bob], body = utf8('hello'), timestamp = TS, bundle, bodyLength, badEd, badDsa, swapBundle, tail = [] }) {
  const b = bundle ?? P.encodeBundle(sender.pub);
  const fps = to.map((r) => P.fingerprintBytes(r.pub));
  const signed = new Writer().bytes(utf8('pqmail/v1/signature')).u16(b.length).bytes(b).u64(timestamp).u8(fps.length);
  fps.forEach((f) => signed.bytes(f));
  const msg = signed.u32(body.length).bytes(body).done();
  const ed = ed25519.sign(msg, sender.edSk).slice();
  const dsa = ml_dsa65.sign(msg, sender.dsaSk).slice();
  if (badEd) ed[3] ^= 1;
  if (badDsa) dsa[3] ^= 1;
  const shown = swapBundle ?? b;
  const w = new Writer().u16(shown.length).bytes(shown).u64(timestamp).u8(fps.length);
  fps.forEach((f) => w.bytes(f));
  return w.u32(bodyLength ?? body.length).bytes(body).bytes(ed).bytes(dsa).bytes(Uint8Array.from(tail)).done();
}

/** Outer envelope. `stanzas` entries are { to, idOf?, broken? }. */
function seal(innerBytes, stanzas) {
  const fileKey = randomBytes(32);
  const h = new Writer().u8(1).u8(stanzas.length);
  for (const { to, idOf = to, broken } of stanzas) {
    const { cipherText, sharedSecret } = xwing.encapsulate(to.pub.kemPk);
    const key = hkdf(sha256, sharedSecret, undefined, concat(utf8('pqmail/v1/wrap'), cipherText), 32);
    const wrapped = chacha20poly1305(key, new Uint8Array(12)).encrypt(broken ? randomBytes(32) : fileKey);
    h.bytes(P.fingerprintBytes(idOf.pub).subarray(0, 8)).bytes(cipherText).bytes(wrapped);
  }
  const nonce = randomBytes(24);
  const head = h.bytes(nonce).done();
  return concat(head, xchacha20poly1305(fileKey, nonce, head).encrypt(innerBytes));
}
const both = [{ to: alice }, { to: bob }];
const make = (opts = {}) => seal(inner(opts), both);

// ---------- messages ----------

const messages = [];
const good = (name, bytes, text, { as = 'bob', timestamp = TS, from = 'alice' } = {}) =>
  messages.push({ name, as, message: toB64(bytes), expect: { textUtf8: toB64(utf8(text)), timestamp, from } });
const bad = (name, bytes, error, as = 'bob') => messages.push({ name, as, message: toB64(bytes), expect: { error } });
/** Invalid input made from the message called `base`, to keep the file small. */
const edit = (name, base, change, error, as = 'bob') => messages.push({ name, as, base, ...change, expect: { error } });

const lib = (text, to = [bob.pub], timestamp = TS) => P.encryptMessage({ sender: alice, recipients: to, text, timestamp });
const basic = lib('hello');
good('basic', basic, 'hello');
good('sender reads own message', basic, 'hello', { as: 'alice' });
good('three recipients, last one reads', lib('x', [bob.pub, carol.pub]), 'x', { as: 'carol' });
good('empty text', lib(''), '');
for (const [name, text] of [
  ['text starting with U+FEFF', '\uFEFFhello'],
  ['NUL, CRLF and trailing spaces', 'a\0b\r\nc \t \n'],
  ['decomposed accents are not normalised', 'e\u0301 \u00e9'],
  ['text that contains an armor marker', `${P.MSG_BEGIN}\nabc`],
]) good(name, lib(text), text);
good('timestamp zero', lib('t', [bob.pub], 0), 't', { timestamp: 0 });
good('largest timestamp', lib('t', [bob.pub], Number.MAX_SAFE_INTEGER), 't', { timestamp: Number.MAX_SAFE_INTEGER });
good('first stanza with my key id is not mine', seal(inner({}), [{ to: carol, idOf: bob }, { to: bob }]), 'hello');
good('first stanza with my key id wraps a wrong key', seal(inner({}), [{ to: bob, broken: true }, { to: bob }]), 'hello');

const S = 8 + 1120 + 48; // one recipient stanza
const HEAD = 2 + 2 * S + 24;
bad('empty input', new Uint8Array(0), 'damaged');
edit('outsider', 'basic', {}, 'notforyou', 'carol');
edit('version 0', 'basic', { set: { 0: 0 } }, 'version');
edit('version 2', 'basic', { set: { 0: 2 } }, 'version');
edit('no recipients', 'basic', { set: { 1: 0 } }, 'damaged');
edit('51 recipients', 'basic', { set: { 1: 51 } }, 'damaged');
edit('recipient count one too low', 'basic', { set: { 1: 1 } }, 'notforyou');
edit('only the version byte', 'basic', { length: 1 }, 'damaged');
edit('cut inside the header', 'basic', { length: HEAD - 1 }, 'damaged');
edit('cut after the header', 'basic', { length: HEAD }, 'damaged');
edit('cut by one byte', 'basic', { length: basic.length - 1 }, 'damaged');
edit('one byte appended', 'basic', { append: 'AA==' }, 'damaged');
for (const [name, at] of [
  ['my key id', 2 + S], ['ML-KEM ciphertext', 2 + S + 8], ['X25519 ciphertext', 2 + S + 8 + 1088], ['wrapped key', 2 + S + 8 + 1120],
  ['other recipient\'s stanza', 2 + 8], ['nonce', HEAD - 1], ['ciphertext', HEAD], ['last byte of the tag', basic.length - 1],
]) edit(`flipped bit: ${name}`, 'basic', { set: { [at]: basic[at] ^ 1 } }, name === 'my key id' ? 'notforyou' : 'damaged');

bad('Ed25519 signature wrong, ML-DSA right', make({ badEd: true }), 'badsignature');
bad('ML-DSA signature wrong, Ed25519 right', make({ badDsa: true }), 'badsignature');
bad('sender label changed after signing', make({ swapBundle: P.encodeBundle({ ...alice.pub, email: 'mallory@example.com' }) }), 'badsignature');
bad('sender keys swapped after signing', make({ swapBundle: P.encodeBundle(carol.pub) }), 'badsignature');
bad('signed for other recipients and re-sealed', make({ to: [alice, carol] }), 'badsignature');
bad('signed for nobody', make({ to: [] }), 'badsignature');
bad('body is not UTF-8', make({ body: Uint8Array.of(0x68, 0xff, 0xfe) }), 'damaged');
bad('body is an encoded surrogate', make({ body: Uint8Array.of(0xed, 0xa0, 0x80) }), 'damaged');
bad('body is overlong UTF-8', make({ body: Uint8Array.of(0xc0, 0xaf) }), 'damaged');
bad('timestamp 2^53', make({ timestamp: 2 ** 53 }), 'damaged');
bad('timestamp 2^53 + 1', make({ timestamp: 2n ** 53n + 1n }), 'damaged');
bad('timestamp 2^64 - 1', make({ timestamp: 2n ** 64n - 1n }), 'damaged');
bad('body length too large', make({ bodyLength: 0xffffffff }), 'damaged');
bad('body length one too small', make({ bodyLength: 4 }), 'damaged');
bad('data after the signatures', make({ tail: [0] }), 'damaged');
bad('sender bundle version 2', make({ bundle: concat(Uint8Array.of(2), P.encodeBundle(alice.pub).subarray(1)) }), 'damaged');
bad('sender bundle cut short', make({ bundle: P.encodeBundle(alice.pub).subarray(0, 100) }), 'damaged');
bad('empty payload', seal(new Uint8Array(0), both), 'damaged');

// ---------- public keys ----------

const keys = [];
const material = concat(alice.pub.kemPk, alice.pub.dsaPk, alice.pub.edPk);
const bundle = (label, rest = material) => new Writer().u8(1).u16(label.length).bytes(label).bytes(rest).done();
const goodKey = (name, label, email) => keys.push({ name, label: toB64(label), expect: { email, fingerprint: P.fingerprint(alice.pub) } });
goodKey('plain', utf8('alice@example.com'), 'alice@example.com');
goodKey('no label', utf8(''), '');
goodKey('upper case and spaces', utf8('  Alice@Example.COM\t\r\n'), 'alice@example.com');
goodKey('U+FEFF around the label is removed', utf8('\uFEFFalice\uFEFF'), 'alice');
goodKey('U+00A0 and U+3000 around the label are removed', utf8('\u00a0alice\u3000'), 'alice');
goodKey('U+0085 and U+001C around the label are kept', utf8('\u0085alice\u001c'), '\u0085alice\u001c');
goodKey('U+200B around the label is kept', utf8('\u200balice'), '\u200balice');
goodKey('non-ASCII lower case', utf8('ÜBER ΟΔΟΣ İ'), 'über οδος i\u0307');
const badKey = (name, bytes, error) => keys.push({ name, bundle: toB64(bytes), expect: { error } });
const plain = P.encodeBundle(alice.pub);
badKey('empty input', new Uint8Array(0), 'badkey');
badKey('version 2', concat(Uint8Array.of(2), plain.subarray(1)), 'version');
badKey('cut by one byte', plain.subarray(0, -1), 'badkey');
badKey('one byte appended', concat(plain, Uint8Array.of(0)), 'badkey');
badKey('label length past the end', new Writer().u8(1).u16(0xffff).bytes(material).done(), 'badkey');
badKey('label is not UTF-8', bundle(Uint8Array.of(0xff)), 'badkey');

// ---------- armor ----------

const armor = [];
const block = (type, bytes) => ({ type, data: toB64(utf8(bytes)) });
const M = (b64) => `${P.MSG_BEGIN}${b64}${P.MSG_END}`;
const K = (b64) => `${P.KEY_BEGIN}${b64}${P.KEY_END}`;
const find = (name, text, ...blocks) => armor.push({ name, text, blocks });
find('one line', M('YWJj'), block('message', 'abc'));
find('quoted, with trailing spaces and CRLF', `> ${P.MSG_BEGIN}  \r\n> YW \r\n>> Jj\r\n> ${P.MSG_END}`, block('message', 'abc'));
find('HTML tags between lines', M('<br>\n<wbr class="x">YW<br/>Jj<span>'), block('message', 'abc'));
find('a key between two messages', `${M('YQ==')} text ${K('Yg==')}\n${M('Yw==')}`, block('message', 'a'), block('key', 'b'), block('message', 'c'));
find('zero-width and non-breaking spaces', M('YW\u200b\u00a0Jj'), block('message', 'abc'));
find('padding missing', M('YWI'), block('message', 'ab'));
find('two characters, padding missing', M('YQ'), block('message', 'a'));
find('padding cut to one of two', M('YQ='));
find('too much padding', M('YWJj='));
find('padding in the middle', M('YQ==YQ=='));
find('one character left over', M('YWJjZ'));
find('unused bits set', M('YR=='), block('message', 'a'));
find('empty block', M('\n'));
find('only padding', M('===='));
find('no end marker', `${P.MSG_BEGIN}\nYWJj`);
find('end marker of the other type', `${P.MSG_BEGIN}YWJj${P.KEY_END}`);
find('lower-case marker', M('YWJj').toLowerCase());
find('a bad block does not hide the next one', `${M('YWJjZ')}${M('YWJj')}`, block('message', 'abc'));

// ---------- vault ----------

const small = { m: 256, t: 1, p: 1 };
const master = masters.bob;
const rec = await P.sealMaster(fromB64(master), 'correct horse', small);
const flip = (b64) => { const b = fromB64(b64); b[0] ^= 1; return toB64(b); };
const vault = [
  { name: 'opens', record: rec, passphrase: 'correct horse', expect: { master } },
  { name: 'passphrase is NFKC-normalised', record: await P.sealMaster(fromB64(master), '\ufb01sh \u212b', small), passphrase: 'fish A\u030a', expect: { master } },
  { name: 'two lanes', record: await P.sealMaster(fromB64(master), 'correct horse', { m: 256, t: 2, p: 2 }), passphrase: 'correct horse', expect: { master } },
  { name: 'wrong passphrase', record: rec, passphrase: 'Correct horse', expect: { error: 'wrongpass' } },
  { name: 'ciphertext changed', record: { ...rec, ct: flip(rec.ct) }, passphrase: 'correct horse', expect: { error: 'wrongpass' } },
  { name: 'nonce changed', record: { ...rec, nonce: flip(rec.nonce) }, passphrase: 'correct horse', expect: { error: 'wrongpass' } },
  { name: 'salt changed', record: { ...rec, salt: flip(rec.salt) }, passphrase: 'correct horse', expect: { error: 'wrongpass' } },
  ...[['version 2', { v: 2 }], ['unknown KDF', { kdf: 'scrypt' }], ['memory above the limit', { m: 1024 * 1024 + 1 }], ['memory below the limit', { m: 7 }],
    ['memory not a whole number', { m: 256.5 }], ['memory as text', { m: '256' }], ['zero passes', { t: 0 }], ['too many passes', { t: 17 }], ['too many lanes', { p: 5 }],
    ['memory too small for the lanes', { m: 16, p: 4 }], ['salt missing', { salt: undefined }], ['salt too short', { salt: toB64(new Uint8Array(4)) }],
    ['salt not base64', { salt: '!!!' }], ['nonce too short', { nonce: toB64(new Uint8Array(12)) }], ['ciphertext too short', { ct: 'YWJj' }],
  ].map(([name, change]) => ({ name, record: { ...rec, ...change }, passphrase: 'correct horse', expect: { error: 'unsupported' } })),
];

const out = { format: 1, producedBy: 'pqmail (JavaScript)', masters, keyMaterial: toB64(material), messages, keys, armor, vault };
const path = new URL('../../../vectors/v1-cases.json', import.meta.url);
await writeFile(path, JSON.stringify(out, null, 1) + '\n');
console.log('wrote', path.pathname);
