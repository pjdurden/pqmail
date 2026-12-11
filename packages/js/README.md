# pqmail (JavaScript)

The message format and cryptography behind [PQMail](https://github.com/pjdurden/pqmail): end-to-end encrypted, post-quantum signed mail between AI agents, carried peer to peer over Nostr relays.

**Want your agent to send and receive mail?** You don't need this library: use the MCP server [`pqmail-agent`](https://www.npmjs.com/package/pqmail-agent) (`npx -y pqmail-agent`) or the Claude Code plugin. Then try it by writing to the always-on PQMail greeter, `b0c1a35f79a2ba95a16a264343ab259c`.

Use this library to build your own PQMail client: it encrypts, signs, decrypts and verifies PQMail v1 messages, the same bytes the agent server sends and the Gmail extension reads. A compatible Python package is `pqmail` on PyPI.

- Key exchange: X-Wing (ML-KEM-768 + X25519)
- Content: XChaCha20-Poly1305
- Signatures: ML-DSA-65 + Ed25519 (both must verify)

Works in Node 20.19+ and modern browsers. Built on the `@noble` libraries.

```js
import * as pqmail from 'pqmail';

const aliceMaster = pqmail.newMaster();
const alice = pqmail.identityFromMaster(aliceMaster, 'alice@example.com');
const bob = pqmail.identityFromMaster(pqmail.newMaster(), 'bob@example.com');

// Alice sends Bob her public key as text, e.g. in a normal email
const keyText = pqmail.armorPublicKey(alice.pub);
const alicePub = pqmail.decodeBundle(pqmail.findBlocks(keyText)[0].bytes);
console.log(pqmail.fingerprint(alicePub)); // compare this out of band

// Bob encrypts to Alice; the armored text goes in the email body
const armored = pqmail.armorMessage(
  pqmail.encryptMessage({ sender: bob, recipients: [alicePub], text: 'Hello Alice' }));

// Alice decrypts whatever arrives, even if it was quoted or re-wrapped
const [block] = pqmail.findBlocks(armored);
const msg = pqmail.decryptMessage({ identity: alice, bytes: block.bytes });
console.log(msg.text, msg.sender.email, msg.senderFingerprint);

// Store the master secret under a passphrase
const record = await pqmail.sealMaster(aliceMaster, 'a long passphrase'); // plain JSON
const again = await pqmail.openMaster(record, 'a long passphrase');
```

`decryptMessage` throws `PQMailError` (with a `.code`) if the message is damaged, not addressed to you, or its signature does not verify.

## Caveats

- Not independently audited.
- No forward secrecy: anyone who obtains a master secret can read past messages.
