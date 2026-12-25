// PQMail v1 message and key format.
//
// Key exchange : X-Wing (ML-KEM-768 + X25519 hybrid KEM)
// Content      : XChaCha20-Poly1305 under a random per-message key,
//                wrapped once per recipient (the sender is always a recipient)
// Signatures   : Ed25519 + ML-DSA-65, both must verify (sign-then-encrypt,
//                with the recipient list inside the signed data)
//
// This file has no browser or extension dependencies so it can be tested in Node.
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { xchacha20poly1305, chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { Writer, Reader, concat, equal, utf8, fromUtf8, toB64, fromB64, toHex } from './bytes.js';
import { armorKey } from './armor.js';
export * from './armor.js';

export const VERSION = 1;
const KEM_PK = xwing.lengths.publicKey;   // 1216
const KEM_CT = xwing.lengths.cipherText;  // 1120
const DSA_PK = ml_dsa65.lengths.publicKey; // 1952
const DSA_SIG = ml_dsa65.lengths.signature; // 3309
const ED_PK = 32;
const ED_SIG = 64;
const WRAPPED = 32 + 16;
const MAX_RECIPIENTS = 50;

export class PQMailError extends Error {
  constructor(code, message) { super(message); this.code = code; }
}

export const normEmail = (e) => String(e || '').trim().toLowerCase();

// ---------- identity ----------

const derive = (master, label) => hkdf(sha256, master, undefined, utf8('pqmail/v1/' + label), 32);

/** Derive all key pairs from one 32-byte master secret. */
export function identityFromMaster(master, email) {
  if (!(master instanceof Uint8Array) || master.length !== 32) throw new Error('master secret must be 32 bytes');
  const kem = xwing.keygen(derive(master, 'kem'));
  const dsa = ml_dsa65.keygen(derive(master, 'dsa'));
  const edSk = derive(master, 'ed');
  const edPk = ed25519.getPublicKey(edSk);
  const pub = { email: normEmail(email), kemPk: kem.publicKey, dsaPk: dsa.publicKey, edPk };
  return { pub, kemSk: kem.secretKey, dsaSk: dsa.secretKey, edSk };
}

export const newMaster = () => randomBytes(32);

// ---------- public key bundle ----------

export function encodeBundle(pub) {
  const email = utf8(normEmail(pub.email));
  if (email.length > 320) throw new Error('email too long');
  return new Writer().u8(VERSION).u16(email.length).bytes(email)
    .bytes(pub.kemPk).bytes(pub.dsaPk).bytes(pub.edPk).done();
}

export function decodeBundle(bytes) {
  try {
    const r = new Reader(bytes);
    const v = r.u8();
    if (v !== VERSION) throw new PQMailError('version', `Unsupported key version ${v}`);
    const email = normEmail(fromUtf8(r.take(r.u16())));
    const pub = { email, kemPk: r.take(KEM_PK).slice(), dsaPk: r.take(DSA_PK).slice(), edPk: r.take(ED_PK).slice() };
    r.end();
    return pub;
  } catch (e) {
    if (e instanceof PQMailError) throw e;
    throw new PQMailError('badkey', 'This public key block is damaged or incomplete.');
  }
}

/** 32-byte hash over the key material only (not the email label). */
export const fingerprintBytes = (pub) =>
  sha256(concat(utf8('pqmail/v1/fingerprint'), pub.kemPk, pub.dsaPk, pub.edPk));

/** Human-comparable fingerprint: first 16 bytes as 8 groups of 4 hex digits. */
export function fingerprint(pub) {
  const hex = toHex(fingerprintBytes(pub).subarray(0, 16)).toUpperCase();
  return hex.match(/.{4}/g).join(' ');
}

export const armorPublicKey = (pub) => armorKey(encodeBundle(pub));

// ---------- encrypt ----------

const keyId = (pub) => fingerprintBytes(pub).subarray(0, 8);
const wrapKey = (shared, kemCt) => hkdf(sha256, shared, undefined, concat(utf8('pqmail/v1/wrap'), kemCt), 32);
const ZERO_NONCE = new Uint8Array(12);

function signedData(senderBundle, timestamp, recipientFps, body) {
  const w = new Writer().bytes(utf8('pqmail/v1/signature')).u16(senderBundle.length).bytes(senderBundle)
    .u64(timestamp).u8(recipientFps.length);
  for (const fp of recipientFps) w.bytes(fp);
  return w.u32(body.length).bytes(body).done();
}

/**
 * Encrypt and sign `text` for the given recipients' public keys.
 * The sender is added as a recipient so they can read their own sent mail.
 */
export function encryptMessage({ sender, recipients, text, timestamp = Date.now() }) {
  const body = utf8(text);
  const all = [sender.pub];
  for (const r of recipients) {
    if (!all.some((p) => equal(fingerprintBytes(p), fingerprintBytes(r)))) all.push(r);
  }
  if (all.length > MAX_RECIPIENTS) throw new PQMailError('toomany', `At most ${MAX_RECIPIENTS - 1} recipients.`);

  const senderBundle = encodeBundle(sender.pub);
  const fps = all.map(fingerprintBytes);
  const toSign = signedData(senderBundle, timestamp, fps, body);
  const edSig = ed25519.sign(toSign, sender.edSk);
  const dsaSig = ml_dsa65.sign(toSign, sender.dsaSk);

  const inner = new Writer().u16(senderBundle.length).bytes(senderBundle).u64(timestamp).u8(fps.length);
  for (const fp of fps) inner.bytes(fp);
  inner.u32(body.length).bytes(body).bytes(edSig).bytes(dsaSig);

  return _seal(inner.done(), all);
}

/** Encrypt an already-built inner payload to a list of public keys. Exported for tests. */
export function _seal(innerBytes, all) {
  const fileKey = randomBytes(32);
  const header = new Writer().u8(VERSION).u8(all.length);
  for (const pub of all) {
    const { cipherText, sharedSecret } = xwing.encapsulate(pub.kemPk);
    const wrapped = chacha20poly1305(wrapKey(sharedSecret, cipherText), ZERO_NONCE).encrypt(fileKey);
    header.bytes(keyId(pub)).bytes(cipherText).bytes(wrapped);
  }
  const nonce = randomBytes(24);
  header.bytes(nonce);
  const head = header.done();
  const ct = xchacha20poly1305(fileKey, nonce, head).encrypt(innerBytes);
  return concat(head, ct);
}

// ---------- decrypt ----------

/** Remove the outer encryption layer. Exported for tests. */
export function _open(identity, bytes) {
  let head, ct, stanzas, nonce;
  try {
    const r = new Reader(bytes);
    const v = r.u8();
    if (v !== VERSION) throw new PQMailError('version', `This message uses format version ${v}, which this version of PQMail cannot read.`);
    const n = r.u8();
    if (n < 1 || n > MAX_RECIPIENTS) throw new Error('bad recipient count');
    stanzas = [];
    for (let i = 0; i < n; i++) stanzas.push({ id: r.take(8), kemCt: r.take(KEM_CT), wrapped: r.take(WRAPPED) });
    nonce = r.take(24);
    head = bytes.subarray(0, r.pos);
    ct = r.rest();
  } catch (e) {
    if (e instanceof PQMailError) throw e;
    throw new PQMailError('damaged', 'This encrypted message is damaged or incomplete.');
  }

  const myId = keyId(identity.pub);
  const mine = stanzas.filter((s) => equal(s.id, myId));
  if (!mine.length) throw new PQMailError('notforyou', 'This message was not encrypted for your key.');

  let inner = null;
  for (const s of mine) {
    try {
      const shared = xwing.decapsulate(s.kemCt, identity.kemSk);
      const fileKey = chacha20poly1305(wrapKey(shared, s.kemCt), ZERO_NONCE).decrypt(s.wrapped);
      inner = xchacha20poly1305(fileKey, nonce, head).decrypt(ct);
      break;
    } catch { /* try next stanza */ }
  }
  if (!inner) throw new PQMailError('damaged', 'This message could not be decrypted: it is damaged or was altered in transit.');
  return inner;
}

/**
 * Decrypt a message with `identity`. Throws PQMailError with code:
 *  'version' | 'damaged' | 'notforyou' | 'badsignature'
 * Returns { text, timestamp, sender (public bundle), senderFingerprint }.
 */
export function decryptMessage({ identity, bytes }) {
  const inner = _open(identity, bytes);

  let senderBundle, sender, timestamp, fps, body, text, edSig, dsaSig;
  try {
    const r = new Reader(inner);
    senderBundle = r.take(r.u16());
    sender = decodeBundle(senderBundle);
    timestamp = r.u64();
    const n = r.u8();
    fps = [];
    for (let i = 0; i < n; i++) fps.push(r.take(32));
    body = r.take(r.u32());
    edSig = r.take(ED_SIG);
    dsaSig = r.take(DSA_SIG);
    r.end();
  } catch {
    throw new PQMailError('damaged', 'This message decrypted but its contents are malformed.');
  }

  const toVerify = signedData(senderBundle, timestamp, fps, body);
  let ok = false;
  try {
    ok = ed25519.verify(edSig, toVerify, sender.edPk) && ml_dsa65.verify(dsaSig, toVerify, sender.dsaPk);
  } catch { ok = false; }
  if (!ok) throw new PQMailError('badsignature', 'The signature on this message is invalid. Do not trust its contents.');

  // The sender signed the recipient list; make sure we were actually on it,
  // so a recipient cannot re-encrypt someone's signed message to a third party.
  const myFp = fingerprintBytes(identity.pub);
  if (!fps.some((fp) => equal(fp, myFp))) {
    throw new PQMailError('badsignature', 'This message was signed for different recipients and re-sent to you. Do not trust it.');
  }

  try { text = fromUtf8(body); } catch {
    throw new PQMailError('damaged', 'This message decrypted but its contents are malformed.');
  }
  return { text, timestamp, sender, senderFingerprint: fingerprint(sender) };
}

export { toB64, fromB64 };
