"""Agent-to-agent (iteration 8): signed, pinned Agent Cards, delegation tokens, the web-researcher agent.

cards.py       build, sign and verify Agent Cards (A2A 1.0)
researcher.py  the second agent, web-researcher, an A2A server (in this process, or its own with uvicorn)
client.py      the support assistant's delegate(): pin, card, token, SendMessage
server.py      the support assistant itself as an A2A server (POST /a2a on the API)
"""
