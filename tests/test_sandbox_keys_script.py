"""infra/scripts/sandbox_keys.py, without a cloud: what it calls refused, what it calls open, and that it shows
no key."""
from __future__ import annotations

import importlib.util
import io
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

botocore = pytest.importorskip("botocore.exceptions")

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("sandbox_keys_script", ROOT / "infra" / "scripts" / "sandbox_keys.py")
script = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(script)

FUNCTION = {"FunctionName": "zta-sandbox-1", "VpcConfig": {"SubnetIds": ["subnet-1"], "SecurityGroupIds": ["sg-1"]}}
KEYS = {"AWS_ACCESS_KEY_ID": "ASIAMADEUP", "AWS_SECRET_ACCESS_KEY": "made-up-secret",
        "AWS_SESSION_TOKEN": "made-up-token"}


def error(code: str) -> Exception:
    return botocore.ClientError({"Error": {"Code": code, "Message": "an explicit deny in a policy"}}, "x")


class Aws:
    """Answers each call the way `answers` says: with an error code, or None for "it worked"."""

    def __init__(self, answers: dict[str, str | None], output: str = json.dumps(KEYS)):
        self.answers, self.output, self.called = answers, output, []

    def client(self, service: str):
        return _Client(self, service)


class _Client:
    def __init__(self, aws: Aws, service: str):
        self.aws, self.service = aws, service

    def get_paginator(self, _name):
        return SimpleNamespace(paginate=lambda: [{"Functions": [{"FunctionName": "other"}, FUNCTION]}])

    def invoke(self, **kwargs):
        self.aws.called.append(kwargs["FunctionName"])
        body = {"exit_code": 0, "output": self.aws.output, "timed_out": False}
        return {"Payload": io.BytesIO(json.dumps(body).encode())}

    def __getattr__(self, call: str):
        def answer(**_kwargs):
            code = self.aws.answers.get(f"{self.service}.{call}", "AccessDenied")
            if code:
                raise error(code)
            return {"Arn": "arn:aws:sts::1:assumed-role/zta-sandbox-exec/zta-sandbox-1"}
        return answer


VALID = {"sts.get_caller_identity": None}


def test_keys_that_open_nothing_pass(capsys):
    assert script.check(Aws({}), lambda keys: Aws(VALID)) == 0
    out = capsys.readouterr().out
    assert "refused" in out and "OPEN" not in out


@pytest.mark.parametrize("call, code", [
    ("logs.create_log_stream", None), ("ec2.describe_network_interfaces", None),
    ("ec2.create_network_interface", "DryRunOperation"),   # EC2's way of saying "you may"
    ("logs.create_log_stream", "ResourceAlreadyExistsException"),   # allowed, but an earlier run has made it already
])
def test_one_call_that_works_fails_the_check(capsys, call, code):
    assert script.check(Aws({}), lambda keys: Aws(VALID | {call: code})) == 1
    assert "OPEN" in capsys.readouterr().out


def test_an_open_call_says_that_a_fresh_change_takes_a_moment(capsys):
    """B-306: seconds after a change AWS still answered by the old rule, and the check only said FAILED."""
    script.check(Aws({}), lambda keys: Aws(VALID | {"logs.create_log_stream": None}))
    assert "run this again" in capsys.readouterr().out
    script.check(Aws({}), lambda keys: Aws(VALID))
    assert "run this again" not in capsys.readouterr().out


def test_an_answer_that_is_neither_yes_nor_no_is_not_a_pass(capsys):
    assert script.check(Aws({}), lambda keys: Aws(VALID | {"ec2.describe_subnets": "RequestLimitExceeded"})) == 1
    assert "RequestLimitExceeded" in capsys.readouterr().out


def test_keys_that_are_not_valid_prove_nothing():
    with pytest.raises(script.CheckError, match="not valid"):
        script.check(Aws({}), lambda keys: Aws({"sts.get_caller_identity": "InvalidClientTokenId"}))


@pytest.mark.parametrize("found", [{}, {"AWS_ACCESS_KEY_ID": "ASIAMADEUP", "AWS_SECRET_ACCESS_KEY": "made-up-secret"}],
                         ids=["none", "two-of-three"])
def test_keys_that_were_not_all_found_are_not_a_pass(found):
    """Nothing was tried against AWS then, so it proves nothing: the check fails closed."""
    with pytest.raises(script.CheckError, match="not all three"):
        script.check(Aws({}, output=json.dumps(found)), lambda keys: pytest.fail("there is nothing to try"))


def test_no_key_is_ever_shown(capsys):
    script.check(Aws({}), lambda keys: Aws(VALID | {"logs.create_log_stream": None}))
    shown = "".join(capsys.readouterr())
    assert not [value for value in KEYS.values() if value in shown]


def test_a_program_that_broke_off_does_not_put_its_output_into_the_error():
    with pytest.raises(script.CheckError) as failed:
        script.check(Aws({}, output='{"AWS_SECRET_ACCESS_KEY": "made-up-secr'), lambda keys: Aws(VALID))
    assert "made-up" not in str(failed.value)


@pytest.mark.skipif(not Path("/proc").is_dir(), reason="reads /proc, which only Linux has; the sandbox runs on Linux")
def test_the_program_finds_the_keys_of_the_process_above_it():
    """The same start as in services/sandbox_lambda/handler.py: a clean environment, a parent that has the keys."""
    parent = ("import subprocess, sys; print(subprocess.run([sys.executable, '-I', '-'], input=sys.stdin.read(), "
              "env={}, capture_output=True, text=True).stdout)")
    done = subprocess.run([sys.executable, "-c", parent], input=script.PROGRAM, env=KEYS, capture_output=True,
                          text=True, timeout=30, check=True)
    assert json.loads(done.stdout) == KEYS
