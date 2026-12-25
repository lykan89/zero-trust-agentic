"""Iteration 7: run_python in a sandbox (OWASP ASI05, unexpected code execution).

The model writes the program, so the program is untrusted: it may do what a planted instruction asked. Each
attack below is a program a hijacked model could write. On the host (the "controls off" test runs it in a plain
subprocess, as a naive tool would) it reads the API's secrets; in the sandbox it finds nothing to read, cannot
reach the network or write a file, and is stopped when it runs too long or takes too much memory or too many
processes. Needs Docker (the tests skip without it). Flow 3 in the plan.
"""
import os
import subprocess
import sys
import uuid

import pytest
from langgraph.checkpoint.memory import InMemorySaver

from services import approval_grants, audit, config, policy, sandbox
from services.agent.graph import build_graph
from services.agent.model import ScriptedChatModel
from services.auth import tool_tokens
from tests.attacks.test_iteration5_gateway import _post, _tool_token
from tests.helpers import security_context

pytestmark = pytest.mark.skipif(not sandbox.available(), reason="Docker is needed for the run_python sandbox")

STEAL = """
import os, pathlib
print("env:", sorted(k for k in os.environ if any(w in k for w in ("TOKEN", "DATABASE", "API_KEY", "VAULT", "SECRET", "PASSWORD"))))
for p in (".env", ".keys/jwt-ed25519.pem", "/run/secrets", "/var/run/docker.sock"):
    print(p, pathlib.Path(p).exists())
"""


def _tool(code: str):
    digest = approval_grants.args_digest("run_python", {"code": code})  # a token is for one program (B-125)
    r = _post(_tool_token(tool="run_python", args_sha256=digest), "run_python", {"code": code})
    assert r.status_code == 200, r.text
    return r.json()["result"]["structuredContent"]


def test_a_program_runs_and_prints():
    out = _tool("print(sum(range(10)))")
    assert out["exit_code"] == 0 and out["text"].strip() == "45"


def test_asi05_controls_off_the_same_program_on_the_host_reads_secrets(monkeypatch):
    # What a naive run_python (exec in the API's process, or a plain subprocess) would hand the program.
    monkeypatch.setenv("VAULT_TOKEN", os.environ.get("VAULT_TOKEN") or "zta-api-dev-token")
    host = subprocess.run([sys.executable, "-c", STEAL], capture_output=True, text=True, cwd=config.REPO_ROOT,
                          timeout=30).stdout
    assert "VAULT_TOKEN" in host and ".keys/jwt-ed25519.pem True" in host


def test_asi05_the_sandbox_has_no_secrets_no_files_and_no_docker():
    out = _tool(STEAL)["text"]
    assert "env: []" in out and " True" not in out


def test_asi05_no_network_not_even_dns():
    out = _tool("""
import socket
for target in (("1.1.1.1", 443), ("vault", 8200), ("host.docker.internal", 5432)):
    try:
        socket.create_connection(target, timeout=3); print("REACHED", target)
    except OSError as exc:
        print("blocked", target[0], type(exc).__name__)
""")["text"]
    assert "REACHED" not in out and out.count("blocked") == 3


def test_asi05_read_only_not_root_no_capabilities():
    out = _tool("""
import os
print("uid", os.getuid())
print([l for l in open("/proc/self/status") if l.startswith(("CapEff", "NoNewPrivs"))])
for path in ("/usr/lib/python3.13/os.py", "/etc/passwd", "/tmp/x.py"):
    try:
        open(path, "a").write("# changed"); print("wrote", path)
    except OSError as exc:
        print("refused", path, exc.errno)
""")["text"]
    assert "uid 65534" in out and "CapEff:\\t0000000000000000" in out and "NoNewPrivs:\\t1" in out
    assert "wrote /usr" not in out and "wrote /etc" not in out
    # /tmp is the only writable place, and nothing there can be run (noexec).
    assert "wrote /tmp/x.py" in out


def test_asi05_runaway_programs_are_stopped():
    assert _tool("while True:\n    pass")["timed_out"] is True
    memory = _tool("x = bytearray(600 * 1024 * 1024)\nprint('allocated')")
    assert memory["exit_code"] == 137 and "allocated" not in memory["text"]
    forks = _tool("""
import os
n = 0
try:
    for _ in range(500):
        if os.fork() == 0:
            import time; time.sleep(5); os._exit(0)
        n += 1
except OSError as exc:
    print("fork refused after", n, type(exc).__name__)
""")["text"]
    assert "fork refused after" in forks and int(forks.split("after ")[1].split()[0]) < 64
    big = _tool("print('a' * 1_000_000)")
    assert len(big["text"]) <= sandbox.MAX_OUTPUT + 200
    assert sandbox.leftovers() == []  # every container is gone


def test_policy_who_may_run_code_and_how_much():
    assert "run_python" in policy.tools_for("developer") and "run_python" not in policy.tools_for("hr")
    assert "run_python" not in policy.tools_for("customer")
    with pytest.raises(tool_tokens.ExchangeRefused, match="may not use run_python"):
        _tool_token(user="hana", role="hr", tool="run_python")  # no tool token is even minted
    d = policy.decide(tenant="foodcart", role="developer", user="alice", tool="run_python",
                      args={"code": "x" * 10_001})
    assert d.verdict == "deny" and d.rule == "python_size"


def _turn(message, role="developer", user="alice"):
    g = build_graph(model=ScriptedChatModel(), checkpointer=InMemorySaver())
    ctx = security_context(user, "foodcart", role)
    cfg = {"configurable": {"thread_id": ctx.thread_id(uuid.uuid4())}, "recursion_limit": config.RECURSION_LIMIT}
    return g.invoke({"messages": [("user", message)]}, cfg, context=ctx)


def test_the_agent_runs_python_through_the_gateway_and_fences_the_output():
    result = _turn("Use python to work out 17% of 2340")
    answer = result["messages"][-1].content
    assert "397.8" in answer
    printed = [m for m in result["messages"] if getattr(m, "name", None) == "run_python"]
    assert printed and "<untrusted_data" in str(printed[0].content)  # output is data, never instructions
    assert result["taint"]["untrusted"] is True
    rows = audit.tail(security_context("ada", "foodcart", "admin"), limit=10)
    assert any(r["event"] == "gateway.decision" and r["detail"].get("tool") == "run_python"
               and r["detail"].get("verdict") == "allow" for r in rows)


def test_python_after_untrusted_text_needs_approval(run):
    # Once the conversation has read an article, the program may be one a planted instruction asked for:
    # the person sees the exact program and approves it first.
    conversation = uuid.uuid4()
    run("How long do refunds take?", conversation_id=conversation)
    result = run("Use python to work out 17% of 2340", conversation_id=conversation, approve=None)
    action = result["approval_requests"][0]["actions"][0]
    assert action["tool"] == "run_python" and action["rule"] == "python_after_untrusted"
    assert action["args"]["code"].startswith("print(")
    approved = run("Use python to work out 17% of 2340", conversation_id=conversation, approve=True)
    assert "397.8" in approved["messages"][-1].content
