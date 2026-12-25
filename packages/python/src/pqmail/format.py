"""PQMail v1 message and key format.

Key exchange : X-Wing (ML-KEM-768 + X25519 hybrid KEM)
Content      : XChaCha20-Poly1305 under a random per-message key, wrapped once
               per recipient (the sender is always a recipient)
Signatures   : Ed25519 + ML-DSA-65, both must verify (sign-then-encrypt, with
               the recipient list inside the signed data)

Byte-for-byte compatible with the JavaScript ``pqmail`` package.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import struct
import time
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from dilithium_py.ml_dsa import ML_DSA_65
from nacl import bindings as _nacl
from nacl.exceptions import CryptoError

from . import _xwing
from .armor import armor_key

VERSION = 1
_KEM_PK = _xwing.PUBLIC_KEY_SIZE
_KEM_CT = _xwing.CIPHERTEXT_SIZE
_DSA_PK = 1952
_DSA_SIG = 3309
_ED_PK = 32
_ED_SIG = 64
_WRAPPED = 32 + 16
_MAX_RECIPIENTS = 50
_ZERO_NONCE = bytes(12)


class PQMailError(Exception):
    """Raised for anything wrong with a key or message.

    ``code`` is one of: ``version``, ``badkey``, ``damaged``, ``notforyou``,
    ``badsignature``, ``toomany``.
    """

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


# What String.prototype.trim removes in JavaScript; str.strip() differs on U+FEFF, U+0085 and U+001C-1F.
_SPACE = "\t\n\v\f\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
_MAX_TIMESTAMP = 2**53 - 1  # the largest whole number every implementation can hold exactly


def _norm_email(email: str | None) -> str:
    return (email or "").strip(_SPACE).lower()


def _hkdf(ikm: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(ikm)


class _Reader:
    def __init__(self, buf: bytes):
        self.buf = buf
        self.pos = 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.buf):
            raise ValueError("truncated data")
        out = self.buf[self.pos : self.pos + n]
        self.pos += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack(">H", self.take(2))[0]

    def u32(self) -> int:
        return struct.unpack(">I", self.take(4))[0]

    def u64(self) -> int:
        return struct.unpack(">Q", self.take(8))[0]

    def rest(self) -> bytes:
        return self.take(len(self.buf) - self.pos)

    def end(self) -> None:
        if self.pos != len(self.buf):
            raise ValueError("unexpected trailing data")


# ---------- keys ----------


@dataclass(frozen=True)
class PublicKey:
    """A contact's public key bundle."""

    email: str
    kem_pk: bytes
    dsa_pk: bytes
    ed_pk: bytes

    def to_bytes(self) -> bytes:
        email = _norm_email(self.email).encode("utf-8")
        if len(email) > 320:
            raise ValueError("email too long")
        return bytes([VERSION]) + struct.pack(">H", len(email)) + email + self.kem_pk + self.dsa_pk + self.ed_pk

    @classmethod
    def from_bytes(cls, data: bytes) -> "PublicKey":
        try:
            r = _Reader(data)
            v = r.u8()
            if v != VERSION:
                raise PQMailError("version", f"Unsupported key version {v}")
            email = _norm_email(r.take(r.u16()).decode("utf-8"))
            pub = cls(email, r.take(_KEM_PK), r.take(_DSA_PK), r.take(_ED_PK))
            r.end()
            return pub
        except PQMailError:
            raise
        except (ValueError, UnicodeDecodeError):
            raise PQMailError("badkey", "This public key block is damaged or incomplete.") from None

    @property
    def fingerprint_bytes(self) -> bytes:
        """32-byte hash over the key material only (not the email label)."""
        return hashlib.sha256(b"pqmail/v1/fingerprint" + self.kem_pk + self.dsa_pk + self.ed_pk).digest()

    @property
    def fingerprint(self) -> str:
        """Human-comparable fingerprint: 8 groups of 4 hex digits."""
        h = self.fingerprint_bytes[:16].hex().upper()
        return " ".join(h[i : i + 4] for i in range(0, 32, 4))

    def armor(self) -> str:
        return armor_key(self.to_bytes())


@dataclass(frozen=True)
class Identity:
    """A full key pair set, derived from one 32-byte master secret."""

    public: PublicKey
    kem_sk: bytes
    dsa_sk: bytes
    ed_sk: bytes

    @classmethod
    def from_master(cls, master: bytes, email: str) -> "Identity":
        if len(master) != 32:
            raise ValueError("master secret must be 32 bytes")
        kem_sk = _hkdf(master, b"pqmail/v1/kem")
        dsa_pk, dsa_sk = ML_DSA_65.key_derive(_hkdf(master, b"pqmail/v1/dsa"))
        ed_sk = _hkdf(master, b"pqmail/v1/ed")
        ed_pk = Ed25519PrivateKey.from_private_bytes(ed_sk).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        pub = PublicKey(_norm_email(email), _xwing.public_key(kem_sk), dsa_pk, ed_pk)
        return cls(pub, kem_sk, dsa_sk, ed_sk)

    @classmethod
    def generate(cls, email: str) -> tuple["Identity", bytes]:
        """Create a new identity. Returns (identity, master_secret); keep the master secret safe."""
        master = new_master()
        return cls.from_master(master, email), master


def new_master() -> bytes:
    return os.urandom(32)


# ---------- messages ----------


@dataclass(frozen=True)
class Message:
    """A decrypted, signature-checked message."""

    text: str
    timestamp: int  # milliseconds since the Unix epoch, as claimed by the sender
    sender: PublicKey

    @property
    def sender_fingerprint(self) -> str:
        return self.sender.fingerprint


def _wrap_key(shared: bytes, kem_ct: bytes) -> bytes:
    return _hkdf(shared, b"pqmail/v1/wrap" + kem_ct)


def _signed_data(sender_bundle: bytes, timestamp: int, fps: list[bytes], body: bytes) -> bytes:
    return b"".join([
        b"pqmail/v1/signature", struct.pack(">H", len(sender_bundle)), sender_bundle,
        struct.pack(">Q", timestamp), bytes([len(fps)]), *fps,
        struct.pack(">I", len(body)), body,
    ])


def _seal(inner: bytes, pubs: list[PublicKey]) -> bytes:
    file_key = os.urandom(32)
    head = bytes([VERSION, len(pubs)])
    for pub in pubs:
        ct, shared = _xwing.encapsulate(pub.kem_pk)
        wrapped = ChaCha20Poly1305(_wrap_key(shared, ct)).encrypt(_ZERO_NONCE, file_key, None)
        head += pub.fingerprint_bytes[:8] + ct + wrapped
    nonce = os.urandom(24)
    head += nonce
    return head + _nacl.crypto_aead_xchacha20poly1305_ietf_encrypt(inner, head, nonce, file_key)


def encrypt(sender: Identity, recipients: list[PublicKey], text: str, *, timestamp: int | None = None) -> bytes:
    """Encrypt and sign ``text``. The sender is added as a recipient.

    Returns the raw message bytes; pass them to ``armor_message`` to get text
    that can be pasted into an email.
    """
    body = text.encode("utf-8")
    ts = int(time.time() * 1000) if timestamp is None else int(timestamp)
    pubs = [sender.public]
    for r in recipients:
        if all(p.fingerprint_bytes != r.fingerprint_bytes for p in pubs):
            pubs.append(r)
    if len(pubs) > _MAX_RECIPIENTS:
        raise PQMailError("toomany", f"At most {_MAX_RECIPIENTS - 1} recipients.")

    bundle = sender.public.to_bytes()
    fps = [p.fingerprint_bytes for p in pubs]
    to_sign = _signed_data(bundle, ts, fps, body)
    ed_sig = Ed25519PrivateKey.from_private_bytes(sender.ed_sk).sign(to_sign)
    dsa_sig = ML_DSA_65.sign(sender.dsa_sk, to_sign)
    inner = b"".join([
        struct.pack(">H", len(bundle)), bundle, struct.pack(">Q", ts), bytes([len(fps)]), *fps,
        struct.pack(">I", len(body)), body, ed_sig, dsa_sig,
    ])
    return _seal(inner, pubs)


def _open(identity: Identity, data: bytes) -> bytes:
    try:
        r = _Reader(data)
        v = r.u8()
        if v != VERSION:
            raise PQMailError("version", f"This message uses format version {v}, which this version of pqmail cannot read.")
        n = r.u8()
        if not 1 <= n <= _MAX_RECIPIENTS:
            raise ValueError("bad recipient count")
        stanzas = [(r.take(8), r.take(_KEM_CT), r.take(_WRAPPED)) for _ in range(n)]
        nonce = r.take(24)
        head = data[: r.pos]
        ct = r.rest()
    except PQMailError:
        raise
    except ValueError:
        raise PQMailError("damaged", "This encrypted message is damaged or incomplete.") from None

    my_id = identity.public.fingerprint_bytes[:8]
    mine = [s for s in stanzas if hmac.compare_digest(s[0], my_id)]
    if not mine:
        raise PQMailError("notforyou", "This message was not encrypted for your key.")
    for _, kem_ct, wrapped in mine:
        try:
            shared = _xwing.decapsulate(kem_ct, identity.kem_sk)
            file_key = ChaCha20Poly1305(_wrap_key(shared, kem_ct)).decrypt(_ZERO_NONCE, wrapped, None)
            return _nacl.crypto_aead_xchacha20poly1305_ietf_decrypt(ct, head, nonce, file_key)
        except (InvalidTag, CryptoError, ValueError):
            continue
    raise PQMailError("damaged", "This message could not be decrypted: it is damaged or was altered in transit.")


def decrypt(identity: Identity, data: bytes) -> Message:
    """Decrypt a message and check its signature. Raises ``PQMailError`` on any failure."""
    inner = _open(identity, data)
    try:
        r = _Reader(inner)
        bundle = r.take(r.u16())
        sender = PublicKey.from_bytes(bundle)
        ts = r.u64()
        if ts > _MAX_TIMESTAMP:
            raise ValueError("timestamp too large")
        fps = [r.take(32) for _ in range(r.u8())]
        body = r.take(r.u32())
        ed_sig = r.take(_ED_SIG)
        dsa_sig = r.take(_DSA_SIG)
        r.end()
    except (ValueError, PQMailError):
        raise PQMailError("damaged", "This message decrypted but its contents are malformed.") from None

    to_verify = _signed_data(bundle, ts, fps, body)
    try:
        Ed25519PublicKey.from_public_bytes(sender.ed_pk).verify(ed_sig, to_verify)
        ok = bool(ML_DSA_65.verify(sender.dsa_pk, to_verify, dsa_sig))
    except (InvalidSignature, ValueError):
        ok = False
    if not ok:
        raise PQMailError("badsignature", "The signature on this message is invalid. Do not trust its contents.")

    # The sender signed the recipient list; make sure we were on it, so a
    # recipient cannot re-encrypt someone's signed message to a third party.
    my_fp = identity.public.fingerprint_bytes
    if not any(hmac.compare_digest(fp, my_fp) for fp in fps):
        raise PQMailError("badsignature", "This message was signed for different recipients and re-sent to you. Do not trust it.")

    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        raise PQMailError("damaged", "This message decrypted but its contents are malformed.") from None
    return Message(text, ts, sender)
