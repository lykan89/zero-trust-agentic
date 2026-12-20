"""Logfire setup must work with no token and send nothing."""
import subprocess
import sys


def test_setup_runs_without_a_token():
    # Fresh process: observability sets LangSmith env vars that must not leak into other tests.
    code = (
        "import os; os.environ['LOGFIRE_TOKEN']=''; os.environ['LOGFIRE_CONSOLE']='false';"
        "from services import observability; observability.setup('zta-test');"
        "import logfire\n"
        "with logfire.span('hello'): pass\n"
        "print('ok')"
    )
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip().endswith("ok")
