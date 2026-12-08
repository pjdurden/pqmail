# PQMail

Post-quantum encryption for the email account you already have. Gmail (or any provider) only ever carries encrypted text.

| Part | Path | What it is |
|---|---|---|
| Browser extension | `extension/` | Adds encrypt, decrypt and key-sharing buttons to Gmail |
| npm package `pqmail` | `packages/js/` | The message format and cryptography in JavaScript |
| PyPI package `pqmail` | `packages/python/` | The same format in Python |
| Test vectors | `vectors/` | Messages from each implementation, checked by the other |

## Cryptography

- Key exchange: X-Wing (ML-KEM-768 + X25519)
- Content: XChaCha20-Poly1305, one random key per message, wrapped for each recipient and for the sender
- Signatures: ML-DSA-65 + Ed25519, both must verify; the recipient list is signed
- Private key: derived from a 32-byte secret, stored under a passphrase with Argon2id

## Extension

    npm install
    npm run build

Open `chrome://extensions`, turn on Developer mode, choose "Load unpacked" and select `extension/dist`.

1. The settings page opens on install: enter your Gmail address and a passphrase, then download the recovery file.
2. In a Gmail compose window, "Share my public key" inserts your key. Send that email to the person you want to hear from.
3. They open it, choose "View public key" and save it. Compare fingerprints over a call, then tick Verified in settings.
4. "Write encrypted message" opens the secure editor. The encrypted block is placed in the compose body; send as normal.
5. On a received message, "Decrypt message" shows the text in a frame the Gmail page cannot read.

## Tests

    npm test                      # JavaScript unit tests and shared vectors
    npm run e2e                   # two browser profiles exchanging mail on a mock Gmail page
                                  # (first run: npx playwright install chromium)
    cd packages/python && uv venv && uv pip install -e ".[test]" && .venv/bin/pytest

## Status and limits

- Prototype. Not independently audited.
- The extension's Gmail integration has been tested against a mock page, not yet against live Gmail.
- Text only: no attachments, and the subject line is not encrypted.
- Sender, recipients and timing remain visible to the mail provider.
- No forward secrecy: anyone who gets your private key and passphrase can read past mail.

MIT licensed.
