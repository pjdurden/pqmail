"""Text markers and block detection for PQMail messages and public keys."""
from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass

MSG_BEGIN = "-----BEGIN PQMAIL MESSAGE-----"
MSG_END = "-----END PQMAIL MESSAGE-----"
KEY_BEGIN = "-----BEGIN PQMAIL PUBLIC KEY-----"
KEY_END = "-----END PQMAIL PUBLIC KEY-----"

_BLOCK_RE = re.compile(r"-----BEGIN PQMAIL (MESSAGE|PUBLIC KEY)-----(.*?)-----END PQMAIL \1-----", re.S)
_TAG_RE = re.compile(r"<[^>]*>")
_NOT_B64_RE = re.compile(r"[^A-Za-z0-9+/=]")


@dataclass(frozen=True)
class Block:
    """One armored block found in a piece of text."""

    type: str  # "message" or "key"
    data: bytes


def _armor(begin: str, end: str, data: bytes) -> str:
    b64 = base64.b64encode(data).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return "\n".join([begin, *lines, end])


def armor_message(data: bytes) -> str:
    return _armor(MSG_BEGIN, MSG_END, data)


def armor_key(data: bytes) -> str:
    return _armor(KEY_BEGIN, KEY_END, data)


def _decode(body: str) -> bytes | None:
    """Base64 with or without padding, by the same rules as ``atob`` in JavaScript."""
    if len(body) % 4 == 0:
        body = body[:-2] if body.endswith("==") else body[:-1] if body.endswith("=") else body
    if "=" in body or len(body) % 4 == 1:
        return None
    try:
        return base64.b64decode(body + "=" * (-len(body) % 4))
    except (binascii.Error, ValueError):
        return None


def find_blocks(text: str) -> list[Block]:
    """Find every PQMail block in ``text``.

    Tolerates what mail clients do to a body: quote prefixes, extra
    whitespace and stray HTML tags.
    """
    out: list[Block] = []
    for m in _BLOCK_RE.finditer(text):
        data = _decode(_NOT_B64_RE.sub("", _TAG_RE.sub("", m.group(2))))
        if data:
            out.append(Block("message" if m.group(1) == "MESSAGE" else "key", data))
    return out
