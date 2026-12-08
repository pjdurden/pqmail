// Text markers and block detection. Kept free of crypto imports so the
// content script can use it without pulling in the crypto libraries.
import { toB64, fromB64 } from './bytes.js';

export const MSG_BEGIN = '-----BEGIN PQMAIL MESSAGE-----';
export const MSG_END = '-----END PQMAIL MESSAGE-----';
export const KEY_BEGIN = '-----BEGIN PQMAIL PUBLIC KEY-----';
export const KEY_END = '-----END PQMAIL PUBLIC KEY-----';
export const ANY_BEGIN = '-----BEGIN PQMAIL ';

function armor(begin, end, bytes) {
  const b64 = toB64(bytes).match(/.{1,64}/g).join('\n');
  return `${begin}\n${b64}\n${end}`;
}

export const armorMessage = (bytes) => armor(MSG_BEGIN, MSG_END, bytes);
export const armorKey = (bytes) => armor(KEY_BEGIN, KEY_END, bytes);

/**
 * Find every PQMail block in a piece of text. Tolerates whatever mail clients
 * do to the body: quote prefixes, extra whitespace, stray HTML tags.
 * Returns [{ type: 'message' | 'key', bytes }].
 */
export function findBlocks(text) {
  const out = [];
  const re = /-----BEGIN PQMAIL (MESSAGE|PUBLIC KEY)-----([\s\S]*?)-----END PQMAIL \1-----/g;
  let m;
  while ((m = re.exec(String(text)))) {
    const body = m[2].replace(/<[^>]*>/g, '').replace(/[^A-Za-z0-9+/=]/g, '');
    try {
      const bytes = fromB64(body);
      if (bytes.length) out.push({ type: m[1] === 'MESSAGE' ? 'message' : 'key', bytes });
    } catch { /* not valid base64: ignore this block */ }
  }
  return out;
}
