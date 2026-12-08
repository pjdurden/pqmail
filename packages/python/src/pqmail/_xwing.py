"""X-Wing hybrid KEM (ML-KEM-768 + X25519), draft-connolly-cfrg-xwing-kem.

The secret key is a 32-byte seed. Sizes: public key 1216, ciphertext 1120,
shared secret 32.
"""
from __future__ import annotations

import hashlib
import os

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from kyber_py.ml_kem import ML_KEM_768

PUBLIC_KEY_SIZE = 1216
CIPHERTEXT_SIZE = 1120
_MLKEM_PK = 1184
_MLKEM_CT = 1088
_LABEL = b"\\.//^\\"


def _x_public(sk: bytes) -> bytes:
    return X25519PrivateKey.from_private_bytes(sk).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def _x_dh(sk: bytes, pk: bytes) -> bytes:
    return X25519PrivateKey.from_private_bytes(sk).exchange(X25519PublicKey.from_public_bytes(pk))


def _expand(seed: bytes) -> tuple[bytes, bytes, bytes, bytes]:
    if len(seed) != 32:
        raise ValueError("X-Wing secret key must be 32 bytes")
    exp = hashlib.shake_256(seed).digest(96)
    pk_m, sk_m = ML_KEM_768.key_derive(exp[:64])
    sk_x = exp[64:96]
    return pk_m, sk_m, sk_x, _x_public(sk_x)


def _combine(ss_m: bytes, ss_x: bytes, ct_x: bytes, pk_x: bytes) -> bytes:
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + _LABEL).digest()


def public_key(seed: bytes) -> bytes:
    pk_m, _, _, pk_x = _expand(seed)
    return pk_m + pk_x


def encapsulate(pk: bytes) -> tuple[bytes, bytes]:
    """Returns (ciphertext, shared_secret)."""
    if len(pk) != PUBLIC_KEY_SIZE:
        raise ValueError("bad X-Wing public key length")
    pk_m, pk_x = pk[:_MLKEM_PK], pk[_MLKEM_PK:]
    ss_m, ct_m = ML_KEM_768.encaps(pk_m)
    ek_x = os.urandom(32)
    ct_x = _x_public(ek_x)
    ss_x = _x_dh(ek_x, pk_x)
    return ct_m + ct_x, _combine(ss_m, ss_x, ct_x, pk_x)


def decapsulate(ct: bytes, seed: bytes) -> bytes:
    if len(ct) != CIPHERTEXT_SIZE:
        raise ValueError("bad X-Wing ciphertext length")
    _, sk_m, sk_x, pk_x = _expand(seed)
    ct_m, ct_x = ct[:_MLKEM_CT], ct[_MLKEM_CT:]
    ss_m = ML_KEM_768.decaps(sk_m, ct_m)
    ss_x = _x_dh(sk_x, ct_x)
    return _combine(ss_m, ss_x, ct_x, pk_x)
