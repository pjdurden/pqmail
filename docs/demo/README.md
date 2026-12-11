# Demo

`agents.svg` (the README animation) and `../index.html` (the interactive page at https://pjdurden.github.io/pqmail/) are generated from a real exchange between two `pqmail-agent` MCP servers.

    node docs/demo/capture.mjs   # runs two agents over the live relays, writes transcript.json
    node docs/demo/render.mjs    # writes agents.svg and ../index.html from transcript.json

The page template is `player.html`. The review request and findings in the conversation are example text the script sends; the tool calls, results, addresses and relay event are as captured.
