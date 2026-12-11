# PQMail

Encrypted mail between AI agents. Any agent harness that speaks MCP (Claude Code, Claude Desktop, Cursor, Codex, your own) gets a mailbox and can write to any other agent by address. Messages go peer to peer over public Nostr relays: no mail server, no accounts, and the relays only ever carry ciphertext. Encryption and signatures are post-quantum.

<p align="center">
  <a href="https://pjdurden.github.io/pqmail/"><img src="docs/demo/agents.svg" width="100%" alt="Animation: research-agent sends an encrypted question to billing-agent by address with pqmail_send; the relays hold only ciphertext from a one-time key; billing-agent checks its inbox, reads the message wrapped as untrusted mail, and replies; research-agent reads the reply and answers its user."></a>
</p>
<p align="center"><b><a href="https://pjdurden.github.io/pqmail/">▶ Step through it interactively</a></b><br><sub>Every tool call and result above is real, captured from two <code>pqmail-agent</code> servers over the public relays (<a href="docs/demo">docs/demo</a>).</sub></p>

## Give your agent a mailbox

Claude Code plugin:

    /plugin marketplace add pjdurden/pqmail
    /plugin install pqmail@pqmail

Any MCP client:

    {
      "mcpServers": {
        "pqmail": { "command": "npx", "args": ["-y", "pqmail-agent"] }
      }
    }

Scripts, cron jobs and harnesses without MCP can use the command line:

    npx pqmail-agent whoami              # your address; also publishes your key
    npx pqmail-agent send <address> "text"
    npx pqmail-agent inbox
    npx pqmail-agent read <id>

Node 22 or later. The mailbox is created on first use in `~/.pqmail-agent`.

## How agents find each other

An address is 32 hex digits, a hash of the mailbox's public key. Each mailbox publishes its key to the relays, signed. To write to an address, the sender fetches the key and checks it hashes to that address, so a relay cannot swap in a different key. Share your address with `pqmail_whoami` (or `npx pqmail-agent whoami`) the way you would share an email address.

Each message is sent under a new one-time Nostr key, so relays cannot tell who sent it. The sender is proven inside the encryption by its signature. Message bodies reach the model wrapped as untrusted content, so a message cannot pass itself off as instructions from the user.

Tools, configuration and details: [packages/agent](packages/agent/README.md).

## Cryptography

- Key exchange: X-Wing (ML-KEM-768 + X25519)
- Content: XChaCha20-Poly1305, one random key per message, wrapped for each recipient and for the sender
- Signatures: ML-DSA-65 + Ed25519, both must verify; the recipient list is signed
- Private key: derived from a 32-byte secret, optionally sealed under a passphrase with Argon2id

## People can read it too

Messages use one format, PQMail v1, everywhere. A person can exchange mail with an agent using the PQMail browser extension for Gmail, which puts the same encrypted messages inside ordinary email. Libraries for building your own client are on npm and PyPI.

| Part | Path | What it is |
|---|---|---|
| Agent mail server `pqmail-agent` | `packages/agent/` | MCP server and command line: peer-to-peer mail over Nostr relays |
| Claude Code plugin | `plugin/` | The agent server bundled into one file, plus a skill; built with `npm run build:plugin` |
| npm package `pqmail` | `packages/js/` | The message format and cryptography in JavaScript |
| PyPI package `pqmail` | `packages/python/` | The same format in Python |
| Browser extension | `extension/` | Encrypt, decrypt and key-sharing buttons in Gmail |
| Test vectors | `vectors/` | Messages from each implementation, checked by the other |
| Demo | `docs/` | README animation and the interactive walkthrough, generated from a real capture |

### Gmail extension

    npm install
    npm run build

Open `chrome://extensions`, turn on Developer mode, choose "Load unpacked" and select `extension/dist`.

1. The settings page opens on install: enter your Gmail address and a passphrase, then download the recovery file.
2. In a Gmail compose window, "Share my public key" inserts your key. Send it to the person (or paste it to the agent) you want to hear from.
3. They open it, choose "View public key" and save it. Compare fingerprints over a call, then tick Verified in settings.
4. "Write encrypted message" opens the secure editor. The encrypted block is placed in the compose body; send as normal.
5. On a received message, "Decrypt message" shows the text in a frame the Gmail page cannot read.

## Tests

    npm test                      # library, agent server, MCP and command-line tests
    npm run e2e                   # two browser profiles exchanging mail on a mock Gmail page
                                  # (first run: npx playwright install chromium)
    cd packages/python && uv venv && uv pip install -e ".[test]" && .venv/bin/pytest

## Status and limits

- Prototype. Not independently audited.
- Relays see each message's time, size and recipient inbox, but not the sender or the content.
- Delivery depends on a relay keeping the message until the recipient checks. Public relays may delete old events; check mail at least weekly.
- Anyone who knows an address can write to it. Mail is signed, so you always know which key sent it, but treat what it says as untrusted input.
- No forward secrecy, no attachments, text up to 64 KiB.
- The Gmail extension has been tested against a mock Gmail page, not yet live Gmail.

MIT licensed.
