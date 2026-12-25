# Test vectors for the PQMail v1 format

Every implementation should pass all of these. Binary values are standard
base64 unless a field says otherwise.

| File | Written by | Holds |
|---|---|---|
| `v1-js.json`, `v1-python.json` | each implementation | Fixed keys, one message and one vault record |
| `v1-cases.json` | JavaScript | Edge cases and invalid input: messages, public keys, armor, vault |
| `v1-cases-python.json` | Python | Messages whose edge cases depend on the writer |

The case files hold:

- `masters`: master secrets. The identity `name` has the label `name@example.com`.
- `messages`: decrypt as identity `as`. The input is `message`, or the message of
  the case named `base` with bytes replaced (`set`: offset to value), then cut to
  `length` bytes, then with `append` added.
- `keys`: decode `bundle`, or the bundle made of version 1, the 2-byte length of
  `label`, `label` and `keyMaterial`.
- `armor`: the `blocks` found in `text`, in order.
- `vault`: open `record` with `passphrase`.

`expect` is either the result or `{ "error": code }`. Message and key codes are
the `PQMailError` codes. Vault codes are `wrongpass` and `unsupported`; Python
raises `WrongPassphrase` and `ValueError` for them.

Signatures and encryption are randomised, so writing the files again changes
them. Do that only to add cases: run `npm run vectors:cases`, then
`python packages/python/scripts/make_cases.py`.
