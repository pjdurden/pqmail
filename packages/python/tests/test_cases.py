"""Edge cases and invalid input shared with the JavaScript implementation."""
import base64
import json
import struct
from functools import cache
from pathlib import Path

import pytest

import pqmail

VECTORS = Path(__file__).resolve().parents[3] / "vectors"
FILES = {n: json.loads((VECTORS / n).read_text(encoding="utf-8")) for n in ("v1-cases.json", "v1-cases-python.json")}


def cases(section):
    return [pytest.param(f, c, id=f"{f}: {c['name']}") for f, v in FILES.items() for c in v.get(section, [])]


@cache
def identity(file, name):
    return pqmail.Identity.from_master(base64.b64decode(FILES[file]["masters"][name]), f"{name}@example.com")


def message_bytes(file, c):
    if "message" in c:
        return base64.b64decode(c["message"])
    b = bytearray(base64.b64decode(next(x for x in FILES[file]["messages"] if x["name"] == c["base"])["message"]))
    for at, value in c.get("set", {}).items():
        b[int(at)] = value
    return bytes(b[: c.get("length", len(b))]) + base64.b64decode(c.get("append", ""))


@pytest.mark.parametrize("file,c", cases("messages"))
def test_message(file, c):
    data, who, want = message_bytes(file, c), identity(file, c["as"]), c["expect"]
    if "error" in want:
        with pytest.raises(pqmail.PQMailError) as e:
            pqmail.decrypt(who, data)
        assert e.value.code == want["error"]
        return
    m = pqmail.decrypt(who, data)
    assert m.text.encode() == base64.b64decode(want["textUtf8"])
    assert m.timestamp == want["timestamp"]
    assert m.sender_fingerprint == identity(file, want["from"]).public.fingerprint


@pytest.mark.parametrize("file,c", cases("keys"))
def test_key(file, c):
    if "label" in c:
        label = base64.b64decode(c["label"])
        data = b"\x01" + struct.pack(">H", len(label)) + label + base64.b64decode(FILES[file]["keyMaterial"])
    else:
        data = base64.b64decode(c["bundle"])
    if "error" in c["expect"]:
        with pytest.raises(pqmail.PQMailError) as e:
            pqmail.PublicKey.from_bytes(data)
        assert e.value.code == c["expect"]["error"]
        return
    pub = pqmail.PublicKey.from_bytes(data)
    assert (pub.email, pub.fingerprint) == (c["expect"]["email"], c["expect"]["fingerprint"])


@pytest.mark.parametrize("file,c", cases("armor"))
def test_armor(file, c):
    got = [{"type": b.type, "data": base64.b64encode(b.data).decode()} for b in pqmail.find_blocks(c["text"])]
    assert got == c["blocks"]


@pytest.mark.parametrize("file,c", cases("vault"))
def test_vault(file, c):
    if "error" in c["expect"]:
        kind = pqmail.WrongPassphrase if c["expect"]["error"] == "wrongpass" else ValueError
        with pytest.raises(kind):
            pqmail.open_master(c["record"], c["passphrase"])
        return
    assert pqmail.open_master(c["record"], c["passphrase"]) == base64.b64decode(c["expect"]["master"])
