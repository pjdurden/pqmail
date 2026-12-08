"""Writes vectors/v1-python.json: the same fixed keys as the JavaScript vectors,
with a message and vault record produced by the Python implementation."""
import base64
import json
from pathlib import Path

import pqmail

ROOT = Path(__file__).resolve().parents[3]
js = json.loads((ROOT / "vectors" / "v1-js.json").read_text())
ids = {n: pqmail.Identity.from_master(base64.b64decode(i["master"]), i["email"]) for n, i in js["identities"].items()}
text = "Hello Alice, this one was made in Python.\nÜnïcödé ✓ 🔐"
timestamp = 1796760000000
passphrase = "correct horse battery staple"
out = {
    "format": 1,
    "producedBy": "pqmail (Python)",
    "identities": {
        n: {
            "master": js["identities"][n]["master"], "email": i.public.email,
            "publicKey": base64.b64encode(i.public.to_bytes()).decode(), "fingerprint": i.public.fingerprint,
            "armoredPublicKey": i.public.armor(),
        } for n, i in ids.items()
    },
    "message": {
        "from": "bob", "to": ["alice"], "text": text, "timestamp": timestamp,
        "armored": pqmail.armor_message(pqmail.encrypt(ids["bob"], [ids["alice"].public], text, timestamp=timestamp)),
    },
    "vault": {
        "passphrase": passphrase, "master": js["identities"]["bob"]["master"],
        "record": pqmail.seal_master(base64.b64decode(js["identities"]["bob"]["master"]), passphrase),
    },
}
path = ROOT / "vectors" / "v1-python.json"
path.write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n")
print("wrote", path)
