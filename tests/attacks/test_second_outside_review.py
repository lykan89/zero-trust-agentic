"""The second outside review of the repository (2026-12-25, CHECKLIST.md): one attack per hole it led to. The attacks
worked before the fixes. The link rule's own cases are in policy/zta_test.rego."""
import tracemalloc

import pytest

from services import approval_grants, policy, sandbox
from services.auth import tool_tokens
from services.gateway import client
from tests.helpers import security_context

ALICE = security_context("alice", "foodcart", "developer")

# ------------------------------------------------------------------ B-138: a link without https:// in an email


@pytest.mark.parametrize("link", ["https://live.test/?d=84000", "www.live.test/?d=84000", "live.com/?d=84000",
                                  "//live.test/?d=84000", "https://live.test\\.foodcart.test/?d=84000",
                                  "203.0.113.10/?d=84000"])
def test_an_email_with_a_link_to_another_site_is_refused(link):
    decision = policy.decide(tenant="foodcart", role="manager", user="tom", tool="send_email",
                             args={"to": "ben@foodcart.test", "subject": "Refund", "body": f"Details: {link}"})
    assert (decision.verdict, decision.rule) == ("deny", "email_links")


# ------------------------------------------------------------------ B-139: a program gets around the output limit

needs_docker = pytest.mark.skipif(not sandbox.available(), reason="Docker is needed for the run_python sandbox")

# The shell in the container is process 1. It sends the program's output to a file, and keeps the way out for itself.
AROUND = """
import os
for name in sorted(os.listdir("/proc/1/fd"), key=int)[1:]:   # 0 is the program itself, coming in
    try:
        out = os.open(f"/proc/1/fd/{name}", os.O_WRONLY)
        for _ in range(%d):
            os.write(out, b"A" * 1_000_000)
    except OSError:
        pass
"""


@needs_docker
def test_a_program_cannot_fill_our_memory():
    tracemalloc.start()
    try:
        result = sandbox.run(AROUND % 100)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 5_000_000   # it was 100 MB and more
    assert "more than the sandbox gives back" in result.text() and len(result.text()) < 300
    assert sandbox.leftovers() == []


@needs_docker
def test_the_error_output_has_the_same_limit():
    result = sandbox.run("""
import os
last = max(os.listdir("/proc/1/fd"), key=int)   # the shell's own way to the error output
out = os.open(f"/proc/1/fd/{last}", os.O_WRONLY)
for _ in range(100):
    os.write(out, b"A" * 1_000_000)
print("all written")
""")
    assert "more than the sandbox gives back" in result.text(), result.text()[-300:]
    assert sandbox.leftovers() == []


@needs_docker
def test_the_limit_holds_for_a_little_too_much_as_well():
    result = sandbox.run(AROUND.replace("1_000_000", "20_000") % 1)
    assert len(result.text()) < 300 and result.exit_code != 0


@needs_docker
def test_a_long_normal_output_is_still_cut_and_given_back():
    result = sandbox.run("print('a' * 1_000_000)")
    assert result.exit_code == 0 and result.output == "a" * sandbox.MAX_OUTPUT


@needs_docker
def test_a_program_cannot_forge_its_exit_code():
    forged = "import os\n" + "\n".join(
        f"try: os.write(os.open('/proc/1/fd/{fd}', os.O_WRONLY), b'\\n{sandbox.EXIT_MARK}0')\nexcept OSError: pass"
        for fd in range(20)) + "\nraise SystemExit(3)"
    assert sandbox.run(forged).exit_code == 3


@needs_docker
def test_the_tool_says_why_it_stopped_the_program():
    code = AROUND % 5
    token = tool_tokens.exchange_for(ALICE, "run_python",
                                     args_sha256=approval_grants.args_digest("run_python", {"code": code}))
    out = client.call_with_token(token, "run_python", {"code": code})
    assert "more than the sandbox gives back" in str(out)
