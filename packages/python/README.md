# pqmail (Python)

Post-quantum encrypted, signed text messages that travel over ordinary email.
Byte-for-byte compatible with the [`pqmail` npm package and browser extension](https://github.com/pjdurden/pqmail).

- Key exchange: X-Wing (ML-KEM-768 + X25519)
- Content: XChaCha20-Poly1305
- Signatures: ML-DSA-65 + Ed25519 (both must verify)

```python
import pqmail

alice, alice_master = pqmail.Identity.generate("alice@example.com")
bob, bob_master = pqmail.Identity.generate("bob@example.com")

# Alice sends Bob her public key as text, e.g. in a normal email
key_text = alice.public.armor()
alice_pub = pqmail.PublicKey.from_bytes(pqmail.find_blocks(key_text)[0].data)
print(alice_pub.fingerprint)  # compare this out of band

# Bob encrypts to Alice; the armored text goes in the email body
armored = pqmail.armor_message(pqmail.encrypt(bob, [alice_pub], "Hello Alice"))

# Alice decrypts whatever arrives, even if it was quoted or re-wrapped
block = pqmail.find_blocks(armored)[0]
msg = pqmail.decrypt(alice, block.data)
print(msg.text, msg.sender.email, msg.sender_fingerprint)

# Store the master secret under a passphrase
record = pqmail.seal_master(alice_master, "a long passphrase")  # JSON-serialisable
assert pqmail.open_master(record, "a long passphrase") == alice_master
```

`decrypt` raises `pqmail.PQMailError` (with a `.code`) if the message is damaged, not addressed to you, or its signature does not verify.

## Caveats

- The ML-KEM and ML-DSA implementations come from `kyber-py` and `dilithium-py`, which are pure Python and **not constant-time**. Fine for scripts and interoperability; do not use it where an attacker can measure timing.
- Not independently audited.
- No forward secrecy: anyone who obtains a master secret can read past messages.
