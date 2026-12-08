// Passphrase protection for the 32-byte master secret.
// The same record is what gets written to the recovery file.
import { argon2idAsync } from '@noble/hashes/argon2.js';
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { utf8, toB64, fromB64 } from './bytes.js';

// 64 MiB, 3 passes (pure-JS Argon2id: roughly half a second on a laptop).
export const DEFAULT_KDF = { m: 64 * 1024, t: 3, p: 1 };
const AAD = utf8('pqmail/v1/vault');

async function kdf(passphrase, salt, { m, t, p }) {
  return argon2idAsync(utf8(passphrase.normalize('NFKC')), salt, { m, t, p, dkLen: 32 });
}

export async function sealMaster(master, passphrase, params = DEFAULT_KDF) {
  const salt = randomBytes(16);
  const nonce = randomBytes(24);
  const key = await kdf(passphrase, salt, params);
  const ct = xchacha20poly1305(key, nonce, AAD).encrypt(master);
  return { v: 1, kdf: 'argon2id', ...params, salt: toB64(salt), nonce: toB64(nonce), ct: toB64(ct) };
}

export async function openMaster(record, passphrase) {
  if (!record || record.v !== 1 || record.kdf !== 'argon2id') throw new Error('Unsupported key file.');
  const { m, t, p } = record;
  // Refuse absurd parameters from an untrusted recovery file.
  if (!(m >= 8 && m <= 1024 * 1024 && t >= 1 && t <= 16 && p >= 1 && p <= 4)) throw new Error('Unsupported key file.');
  const key = await kdf(passphrase, fromB64(record.salt), { m, t, p });
  try {
    return xchacha20poly1305(key, fromB64(record.nonce), AAD).decrypt(fromB64(record.ct));
  } catch {
    const e = new Error('Wrong passphrase.');
    e.code = 'wrongpass';
    throw e;
  }
}
