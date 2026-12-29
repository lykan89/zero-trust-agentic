"""What can somebody do with the AWS keys of the code sandbox, once a program has copied them out of it?

    python infra/scripts/sandbox_keys.py        # needs infra/persistent on AWS, no running session

Lambda gives every function the keys of its role, and a program can read them in the environment of the process above it
(B-58). It has no network to use them there, but it can print them, and then they work from anywhere. So this script
does exactly that: a program in the sandbox prints the keys, and they are tried from here. Everything has to be refused.

The keys stay in this script's memory. They are not printed, not written to a file and not passed on a command line. Two
calls would change something if they were allowed: the network interface is only asked about (dry run), and an empty log
stream called "sandbox-keys-check" would stay in the function's own log.
"""
from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Callable
from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError

REGION = "ap-southeast-2"
FUNCTIONS = "zta-sandbox"
LOG = "/aws/lambda/zta-sandbox"
REFUSED = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation"}
# EC2: "the request would have succeeded, but the dry run flag is set". Logs: an earlier run has made the stream.
WORKED = {"DryRunOperation", "ResourceAlreadyExistsException"}

PROGRAM = """
import glob, json
found = {}
for path in glob.glob("/proc/[0-9]*/environ"):
    try:
        entries = open(path, "rb").read().split(b"\\0")
    except OSError:
        continue
    for name, _, value in (entry.decode("utf-8", "replace").partition("=") for entry in entries):
        if name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
            found[name] = value
print(json.dumps(found))
"""


class CheckError(RuntimeError):
    """The check could not be made, so it says nothing about the keys."""


def _sandbox(owner: Any) -> dict:
    """One of the sandbox functions. They all have the same role."""
    for page in owner.client("lambda").get_paginator("list_functions").paginate():
        for function in page["Functions"]:
            if function["FunctionName"].startswith(FUNCTIONS):
                return function
    raise CheckError(f"there is no function called {FUNCTIONS}... in {REGION}. Has infra/persistent been applied?")


def _keys_from(owner: Any, function: dict) -> dict[str, str]:
    reply = owner.client("lambda").invoke(FunctionName=function["FunctionName"],
                                          Payload=json.dumps({"code": PROGRAM}).encode())
    try:
        return json.loads(json.loads(reply["Payload"].read())["output"])
    except (KeyError, ValueError):
        raise CheckError("the program in the sandbox did not end as it should") from None   # its output may hold a key


def _verdict(call: Callable[[], Any]) -> str:
    try:
        call()
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code in REFUSED:
            return "refused"
        return "OPEN" if code in WORKED else f"unclear ({code})"
    return "OPEN"


def _calls(thief: Any, function: dict) -> dict[str, Callable[[], Any]]:
    """What the role was given, and a few things that somebody would look for first."""
    ec2, logs = thief.client("ec2"), thief.client("logs")
    subnet, groups = function["VpcConfig"]["SubnetIds"][0], function["VpcConfig"]["SecurityGroupIds"]
    return {
        "list the network interfaces": lambda: ec2.describe_network_interfaces(MaxResults=5),
        "list the subnets": lambda: ec2.describe_subnets(MaxResults=5),
        "make a network interface (dry run)": lambda: ec2.create_network_interface(SubnetId=subnet, Groups=groups,
                                                                                  DryRun=True),
        "write into the function's log": lambda: logs.create_log_stream(logGroupName=LOG,
                                                                        logStreamName="sandbox-keys-check"),
        "list the logs": lambda: logs.describe_log_groups(limit=5),
        "list the functions": lambda: thief.client("lambda").list_functions(MaxItems=5),
        "list the buckets": lambda: thief.client("s3").list_buckets(),
        "list the secrets": lambda: thief.client("secretsmanager").list_secrets(MaxResults=5),
    }


def check(owner: Any, session_with: Callable[[dict[str, str]], Any]) -> int:
    function = _sandbox(owner)
    keys = _keys_from(owner, function)
    if set(keys) != {"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"}:
        raise CheckError("not all three keys were found, so nothing was tried against AWS")
    thief = session_with(keys)
    try:
        who = thief.client("sts").get_caller_identity()["Arn"]     # always allowed, so it tells good keys from bad ones
    except ClientError as exc:
        raise CheckError(f"the copied keys are not valid ({exc.response['Error']['Code']})") from None
    print(f"A program in the sandbox read the keys of {who.rsplit(':', 1)[-1]}. Tried from this computer:")
    verdicts = {what: _verdict(call) for what, call in _calls(thief, function).items()}
    for what, verdict in verdicts.items():
        print(f"  {what:<36}{verdict}")
    good = set(verdicts.values()) == {"refused"}
    print("PASSED: the copied keys open nothing." if good else "FAILED: the copied keys are worth something.")
    if "OPEN" in verdicts.values():
        print("If infra/persistent was applied just now, run this again in a few minutes: AWS needs a moment until a "
              "new rule counts everywhere.")
    return 0 if good else 1


def _own_session() -> Any:
    """Your own sign-in, from the AWS command line: it knows every kind of sign-in, boto3 alone does not."""
    done = subprocess.run(["aws", "configure", "export-credentials"], capture_output=True, text=True, timeout=60,
                          check=False)
    if done.returncode:
        raise CheckError("the AWS command line is not signed in")
    mine = json.loads(done.stdout)
    return boto3.session.Session(mine["AccessKeyId"], mine["SecretAccessKey"], mine.get("SessionToken"), REGION)


def _session_with(keys: dict[str, str]) -> Any:
    return boto3.session.Session(keys["AWS_ACCESS_KEY_ID"], keys["AWS_SECRET_ACCESS_KEY"], keys["AWS_SESSION_TOKEN"],
                                 REGION)


if __name__ == "__main__":
    try:
        sys.exit(check(_own_session(), _session_with))
    except (CheckError, ClientError, BotoCoreError, OSError, subprocess.TimeoutExpired) as problem:
        sys.exit(f"Not checked: {problem}")
