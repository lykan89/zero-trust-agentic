"""Logfire setup must work with no token and send nothing."""
import os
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


def test_a_console_that_cannot_print_a_character_still_gets_the_line():
    # Output sent to a file on Windows is cp1252: it has no arrow, and Logfire's console then lost the whole line.
    code = (
        "import os; os.environ['LOGFIRE_TOKEN']=''; os.environ['LOGFIRE_CONSOLE']='true';"
        "from services import observability; observability.setup('zta-test');"
        "import logfire; logfire.info('before \u2192 after')"
    )
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, timeout=60,
                         env={**os.environ, "PYTHONIOENCODING": "cp1252"})
    assert out.returncode == 0, out.stderr
    assert b"before ? after" in out.stdout and b"UnicodeEncodeError" not in out.stderr
