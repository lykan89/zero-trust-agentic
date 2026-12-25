"""The code-runner MCP server (iteration 7): run_python in a throw-away sandbox (services/sandbox.py).

Its token audience is zta-tools/code-runner and its Vault AppRole (zta-sandbox) reads nothing: the server needs
no database and no secret, and the sandbox it starts gets none either. Only the program's printed output comes
back; the agent fences it as untrusted data, because the program may have processed text other people wrote.

The token names the one program it is for (the digest of its text), so whatever carries the token can't have another
one run, also not after a person approved this one. The approval itself is not spent here: that takes a database
login, and running the same program twice within the token's minute changes nothing.
"""
from __future__ import annotations

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError

from services import approval_grants, sandbox
from services.observability import Standalone
from services.tool_args import Code

from . import common

mcp = FastMCP("zta-code-runner", instructions="Runs short Python programs in a sandbox with no network, files or "
                                               "secrets. Identity comes from the tool token only.")


@mcp.tool
def run_python(code: Code) -> dict:
    """Run a short Python 3.13 program in a sandbox (no network, no files, no secrets, 10 seconds) and return what
    it prints. For calculations and data processing."""
    who = common.caller("code-runner", "run_python")
    if who.args_sha256 != approval_grants.args_digest("run_python", {"code": code}):
        raise ToolError("Refused (args_mismatch): this program is not the one the tool token was made for.")
    if len(code) > sandbox.MAX_CODE:
        raise ToolError(f"Refused: the program is longer than {sandbox.MAX_CODE} characters.")
    try:
        result = sandbox.run(code, owner=(who.tenant, who.user))
    except sandbox.SandboxUnavailable as exc:
        raise ToolError(f"The code sandbox is not available here ({exc}). Nothing ran.") from exc
    return {"text": result.text(), "exit_code": result.exit_code, "timed_out": result.timed_out,
            "seconds": round(result.seconds, 2)}


def http_app():
    return common.http_app(mcp)


app = Standalone(http_app(), "zta-mcp-code-runner")
