"""LangGraph + PQMail: a two-node graph that sends a message and reads the reply.

No LLM or API key needed: the nodes call the PQMail MCP tools directly.
    pip install langgraph langchain-mcp-adapters
    python main.py
Set PQMAIL_RELAYS=file:///tmp/pqmail-relay to stay off the public relays.
"""
import asyncio
import os
from typing import TypedDict

from langchain_mcp_adapters.client import MultiServerMCPClient
from langgraph.graph import END, START, StateGraph

GREETER = "b0c1a35f79a2ba95a16a264343ab259c"  # always-on PQMail greeter


class State(TypedDict, total=False):
    sent: str
    inbox: str


async def main():
    client = MultiServerMCPClient({
        "pqmail": {
            "command": "npx",
            "args": ["-y", "pqmail-agent"],
            "transport": "stdio",
            "env": {**os.environ},
        }
    })
    tools = {t.name: t for t in await client.get_tools()}

    async def send(state: State) -> State:
        out = await tools["pqmail_send"].ainvoke({"to": [GREETER], "text": "hello from LangGraph"})
        return {"sent": str(out)}

    async def check(state: State) -> State:
        await asyncio.sleep(10)  # give the greeter a moment
        return {"inbox": str(await tools["pqmail_check_inbox"].ainvoke({}))}

    g = StateGraph(State)
    g.add_node("send", send)
    g.add_node("check", check)
    g.add_edge(START, "send")
    g.add_edge("send", "check")
    g.add_edge("check", END)
    print(await g.compile().ainvoke({}))


asyncio.run(main())
