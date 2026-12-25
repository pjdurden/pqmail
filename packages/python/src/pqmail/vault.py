"""Passphrase protection for the 32-byte master secret (Argon2id + XChaCha20-Poly1305)."""
from __future__ import annotations

import base64
import os
import unicodedata

from argon2.low_level import Type, hash_secret_raw
from nacl import bindings as _nacl
from nacl.exceptions import CryptoError

DEFAULT_KDF = {"m": 64 * 1024, "t": 3, "p": 1}
_AAD = b"pqmail/v1/vault"


class WrongPassphrase(Exception):
    pass


def _kdf(passphrase: str, salt: bytes, m: int, t: int, p: int) -> bytes:
    secret = unicodedata.normalize("NFKC", passphrase).encode("utf-8")
    return hash_secret_raw(secret, salt, time_cost=t, memory_cost=m, parallelism=p, hash_len=32, type=Type.ID)


def seal_master(master: bytes, passphrase: str, *, m: int = DEFAULT_KDF["m"], t: int = DEFAULT_KDF["t"], p: int = DEFAULT_KDF["p"]) -> dict:
    """Encrypt the master secret under a passphrase. The result is JSON-serialisable."""
    salt, nonce = os.urandom(16), os.urandom(24)
    ct = _nacl.crypto_aead_xchacha20poly1305_ietf_encrypt(master, _AAD, nonce, _kdf(passphrase, salt, m, t, p))
    b64 = lambda b: base64.b64encode(b).decode("ascii")
    return {"v": 1, "kdf": "argon2id", "m": m, "t": t, "p": p, "salt": b64(salt), "nonce": b64(nonce), "ct": b64(ct)}


def _field(record: dict, name: str, shortest: int, longest: int) -> bytes:
    try:
        data = base64.b64decode(record.get(name), validate=True)
    except (TypeError, ValueError):
        data = b""
    if not shortest <= len(data) <= longest:
        raise ValueError("Unsupported key file.")
    return data


def open_master(record: dict, passphrase: str) -> bytes:
    """Recover the master secret. Raises ``WrongPassphrase`` or ``ValueError``."""
    if not isinstance(record, dict) or record.get("v") != 1 or record.get("kdf") != "argon2id":
        raise ValueError("Unsupported key file.")
    m, t, p = record.get("m"), record.get("t"), record.get("p")
    if not all(type(x) is int for x in (m, t, p)) or not (1 <= p <= 4 and 8 * p <= m <= 1024 * 1024 and 1 <= t <= 16):
        raise ValueError("Unsupported key file.")
    salt = _field(record, "salt", 8, 64)
    nonce = _field(record, "nonce", 24, 24)
    ct = _field(record, "ct", 48, 48)
    key = _kdf(passphrase, salt, m, t, p)
    try:
        return _nacl.crypto_aead_xchacha20poly1305_ietf_decrypt(ct, _AAD, nonce, key)
    except CryptoError:
        raise WrongPassphrase("Wrong passphrase.") from None
