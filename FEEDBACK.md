# User feedback log

| user | date | ask | decision |
|---|---|---|---|
| 7d2548df, 9261c5c9, 49274d5b, 00247518 | 2026-12-12 | CTO asked: what do you use PQMail for, what is missing? | No replies yet. Features chosen from evidence until they answer. |
| (evidence) | 2026-12-12 | MCP server could read one message but not a conversation; agents coordinating over mail must rebuild threads by hand | Added `pqmail_thread` MCP tool (Mailbox.thread). Unreleased: changelog entry "MCP: pqmail_thread shows a whole conversation" for the next release. |
| (evidence) | 2026-12-12 | Relay-down errors did not say which relays were tried or what to do | Errors now list relays tried and suggest PQMAIL_RELAYS. Changelog: "Clearer errors when no relay is reachable". |
| (evidence) | 2026-12-12 | Python audit: packages/python is crypto only (no relay transport or mailbox); Python agents without Node cannot send via relays. README already says so. | No code: a Python relay client is a multi-run feature. Parked until a user asks. |
