// Small byte helpers shared by the crypto core. No browser or extension APIs here.
const te = new TextEncoder();
// ignoreBOM: keep a leading U+FEFF, which is part of the signed text.
const td = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

export const utf8 = (s) => te.encode(s);
export const fromUtf8 = (b) => td.decode(b);

export function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

export function equal(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

export function toB64(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}

export function fromB64(str) {
  const s = atob(str);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

export const toHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

export class Writer {
  constructor() { this.parts = []; }
  u8(n) { this.parts.push(Uint8Array.of(n & 0xff)); return this; }
  u16(n) { this.parts.push(Uint8Array.of((n >> 8) & 0xff, n & 0xff)); return this; }
  u32(n) { this.parts.push(Uint8Array.of((n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff)); return this; }
  u64(n) { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n)); this.parts.push(b); return this; }
  bytes(b) { this.parts.push(b); return this; }
  done() { return concat(...this.parts); }
}

export class Reader {
  constructor(buf) { this.buf = buf; this.pos = 0; }
  take(n) {
    if (n < 0 || this.pos + n > this.buf.length) throw new Error('truncated data');
    const out = this.buf.subarray(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }
  u8() { return this.take(1)[0]; }
  u16() { const b = this.take(2); return (b[0] << 8) | b[1]; }
  u32() { const b = this.take(4); return ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0; }
  u64() {
    const b = this.take(8);
    const n = Number(new DataView(b.buffer, b.byteOffset, 8).getBigUint64(0));
    if (!Number.isSafeInteger(n)) throw new Error('number too large'); // would not survive as a JS number
    return n;
  }
  rest() { return this.take(this.buf.length - this.pos); }
  end() { if (this.pos !== this.buf.length) throw new Error('unexpected trailing data'); }
}
