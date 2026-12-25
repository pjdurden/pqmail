"""Writes vectors/v1-cases-python.json: messages made by the Python
implementation for the edge cases that depend on how a message is written."""
import base64
import json
from pathlib import Path

import pqmail

ROOT = Path(__file__).resolve().parents[3]
masters = json.loads((ROOT / "vectors" / "v1-cases.json").read_text(encoding="utf-8"))["masters"]
ids = {n: pqmail.Identity.from_master(base64.b64decode(m), f"{n}@example.com") for n, m in masters.items()}
alice, bob, carol = ids["alice"], ids["bob"], ids["carol"]
TS = 1796760000000
b64 = lambda b: base64.b64encode(b).decode("ascii")

messages = []


def good(name, text, *, to=(bob,), reader="bob", timestamp=TS):
    data = pqmail.encrypt(alice, [p.public for p in to], text, timestamp=timestamp)
    messages.append({"name": name, "as": reader, "message": b64(data),
                     "expect": {"textUtf8": b64(text.encode()), "timestamp": timestamp, "from": "alice"}})
    return data


basic = good("basic", "hello")
good("three recipients, last one reads", "x", to=(bob, carol), reader="carol")
good("empty text", "")
good("text starting with U+FEFF", "\ufeffhello")
good("NUL, CRLF and trailing spaces", "a\0b\r\nc \t \n")
good("largest timestamp", "t", timestamp=2**53 - 1)

stanza = 8 + 1120 + 48
for name, change, error, reader in [
    ("outsider", {}, "notforyou", "carol"),
    ("version 2", {"set": {"0": 2}}, "version", "bob"),
    ("other recipient's stanza changed", {"set": {"10": basic[10] ^ 1}}, "damaged", "bob"),
    ("wrapped key changed", {"set": {str(2 + 2 * stanza - 1): basic[2 + 2 * stanza - 1] ^ 1}}, "damaged", "bob"),
    ("cut by one byte", {"length": len(basic) - 1}, "damaged", "bob"),
]:
    messages.append({"name": name, "as": reader, "base": "basic", **change, "expect": {"error": error}})

path = ROOT / "vectors" / "v1-cases-python.json"
path.write_text(json.dumps({"format": 1, "producedBy": "pqmail (Python)", "masters": masters, "messages": messages}, indent=1) + "\n", encoding="utf-8")
print("wrote", path)
