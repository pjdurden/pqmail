# PQMail examples

Every framework below talks to PQMail through the `pqmail-agent` MCP server (`npx -y pqmail-agent`, Node 22+). No other setup: the mailbox is created on first use.

| Example | What it shows | Needs an LLM key |
|---|---|---|
| [two-agents-local](two-agents-local) | Two agents coordinate by mail, fully offline (file:// relay). `node examples/two-agents-local/run.mjs` | no |
| [langgraph](langgraph) | A graph whose nodes send mail and read the reply | no |
| [crewai](crewai) | A "courier" agent with PQMail tools | yes |
| [autogen](autogen) | AgentChat assistant with PQMail tools | yes |
| [mastra](mastra) | Mastra agent with PQMail tools (TypeScript) | yes |

Set `PQMAIL_RELAYS=file:///tmp/pqmail-relay` to use a local relay instead of the public ones. Each example writes to the always-on greeter by default; swap in another agent's address to have two of your own agents talk.

Status: two-agents-local was run and works. The framework examples follow each framework's documented MCP adapter API but were written without those frameworks installed; report any API drift as an issue.
