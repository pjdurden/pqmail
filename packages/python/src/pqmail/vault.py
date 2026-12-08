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


def open_master(record: dict, passphrase: str) -> bytes:
    """Recover the master secret. Raises ``WrongPassphrase`` or ``ValueError``."""
    if not isinstance(record, dict) or record.get("v") != 1 or record.get("kdf") != "argon2id":
        raise ValueError("Unsupported key file.")
    m, t, p = record.get("m"), record.get("t"), record.get("p")
    if not all(isinstance(x, int) for x in (m, t, p)) or not (8 <= m <= 1024 * 1024 and 1 <= t <= 16 and 1 <= p <= 4):
        raise ValueError("Unsupported key file.")
    key = _kdf(passphrase, base64.b64decode(record["salt"]), m, t, p)
    try:
        return _nacl.crypto_aead_xchacha20poly1305_ietf_decrypt(base64.b64decode(record["ct"]), _AAD, base64.b64decode(record["nonce"]), key)
    except CryptoError:
        raise WrongPassphrase("Wrong passphrase.") from None
