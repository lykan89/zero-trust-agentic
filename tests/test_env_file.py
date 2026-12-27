"""`python -m services.env_file` makes .env, or adds what a newer version needs to the one you have (B-236)."""
import json
import os
import re
import shutil
import subprocess

import pytest
import yaml

from services import env_file
from tests.helpers import REPO


@pytest.fixture
def here(tmp_path, monkeypatch):
    monkeypatch.setattr(env_file, "ROOT", tmp_path)
    (tmp_path / ".env.example").write_bytes(env_file.EXAMPLE.read_bytes())
    monkeypatch.setattr(env_file, "EXAMPLE", tmp_path / ".env.example")
    return tmp_path


def value(name: str, text: bytes) -> bytes:
    found = re.findall(rb"(?m)^%s=(.*?)\r?$" % name.encode(), text)
    assert len(found) == 1, (name, found)
    return found[0]


def test_the_repository_names_no_value_for_a_secret_that_is_made_up():
    example = env_file.EXAMPLE.read_bytes()
    assert env_file.MADE_UP and [value(name, example) for name in env_file.MADE_UP] == [b""] * len(env_file.MADE_UP)


def test_a_new_env_is_the_example_with_random_secrets(here, capsys):
    env_file.main()
    first = (here / ".env").read_bytes()
    (here / ".env").unlink()
    env_file.main()
    second = (here / ".env").read_bytes()
    for name in env_file.MADE_UP:
        assert re.fullmatch(rb"[0-9a-f]{48}", value(name, first)) and value(name, first) != value(name, second)
        first = first.replace(value(name, first), b"")
    assert first == (here / ".env.example").read_bytes()
    said = capsys.readouterr().out
    assert all(name in said and value(name, second).decode() not in said for name in env_file.MADE_UP)


@pytest.mark.parametrize("end", [b"\n", b"\r\n", b""], ids=["linux", "windows", "no-last-line-end"])
def test_an_older_env_gets_only_what_it_lacks(here, end):
    old = b"MODEL=caf\xe9" + (end or b"\n") + b"OPENAI_API_KEY=mine" + end     # not UTF-8: an editor on Windows
    (here / ".env").write_bytes(old)
    env_file.main()
    new = (here / ".env").read_bytes()
    assert new.startswith(old) and b"mineVAULT" not in new
    assert all(len(value(name, new)) == 48 for name in env_file.MADE_UP)
    assert {line.endswith(b"\r\n") for line in new.splitlines(keepends=True)} == {end == b"\r\n"}
    env_file.main()
    assert (here / ".env").read_bytes() == new, "a second run changes nothing"


def test_a_value_stays_and_an_empty_line_is_filled_in_its_place(here, capsys):
    name = env_file.MADE_UP[0]
    (here / ".env").write_bytes(b"%s=mine   # kept\nB=2\n" % name.encode())
    env_file.main()
    assert (here / ".env").read_bytes().startswith(b"%s=mine   # kept\nB=2\n" % name.encode())
    (here / ".env").write_bytes(b"%s=   # to do\nB=2\n" % name.encode())
    env_file.main()
    assert re.match(rb"%s=[0-9a-f]{48}   # to do\nB=2\n" % name.encode(), (here / ".env").read_bytes())


@pytest.mark.skipif(os.name == "nt", reason="Windows has no such rights")
def test_a_new_env_is_for_its_owner_only_and_an_old_one_keeps_its_rights(here):
    env_file.main()
    assert (here / ".env").stat().st_mode & 0o777 == 0o600
    (here / ".env").write_bytes(b"A=1\n")
    (here / ".env").chmod(0o640)
    env_file.main()
    assert b"A=1\n" in (here / ".env").read_bytes() and (here / ".env").stat().st_mode & 0o777 == 0o640


def test_a_run_that_breaks_off_leaves_the_old_env_whole(here, monkeypatch):
    # It holds the only copy of somebody's keys.
    (here / ".env").write_bytes(b"OPENAI_API_KEY=mine\n")
    real = type(here).write_bytes

    def disk_full(path, text):
        real(path, text[:5])
        raise OSError("No space left on device")
    monkeypatch.setattr(type(here), "write_bytes", disk_full)
    with pytest.raises(OSError, match="space"):
        env_file.main()
    assert (here / ".env").read_bytes() == b"OPENAI_API_KEY=mine\n"
    assert sorted(f.name for f in here.iterdir()) == [".env", ".env.example"]     # no half file with secrets either


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX shell")
@pytest.mark.parametrize("given", ["", "made-up-here"], ids=["empty", "from .env"])
def test_vault_opens_for_no_value_that_can_be_guessed(tmp_path, given):
    # Every other login of the local Vault falls back to zta-<name>-dev-secret, and everybody can read that in init.sh.
    fake = tmp_path / "vault"
    fake.write_text(f'#!/bin/sh\necho "$*" >> "{tmp_path}/said"\n', encoding="utf-8")
    fake.chmod(0o755)
    env = {"PATH": f"{tmp_path}:{os.environ['PATH']}"}
    env |= {name.removeprefix("VAULT_"): given for name in env_file.MADE_UP if name.startswith("VAULT_SECRET_ID_")}
    done = subprocess.run(["sh", str(REPO / "vault" / "init.sh")], env=env, capture_output=True, text=True, timeout=30,
                          check=False)
    assert done.returncode == 0, done.stderr
    ids = dict(re.findall(r"role/zta-(\S+)/custom-secret-id secret_id=(\S+)", (tmp_path / "said").read_text("utf-8")))
    for name in (n for n in env_file.MADE_UP if n.startswith("VAULT_SECRET_ID_")):
        found = ids[name.removeprefix("VAULT_SECRET_ID_").lower().replace("_", "-")]
        assert (found == given) if given else re.fullmatch(r"[0-9a-f-]{36}", found)
        assert (name in done.stderr) == (not given)      # says what is missing, and where


def test_docker_compose_hands_on_every_secret_that_is_made_up():
    services = yaml.safe_load((REPO / "docker-compose.yml").read_text(encoding="utf-8"))["services"]
    given = services["vault-init"]["environment"] | services["keycloak"]["environment"]
    for name in env_file.MADE_UP:
        assert given[name.removeprefix("VAULT_")] == f"${{{name}:-}}"


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX shell")
@pytest.mark.parametrize("given", ["", "made-up-here"], ids=["empty", "from .env"])
def test_keycloak_never_takes_an_empty_secret(given):
    # The realm file names ${APPROVAL_CLIENT_SECRET}, and Keycloak puts in what it stands for: "" opened the client.
    clients = json.loads((REPO / "keycloak" / "realm-zta.json").read_text(encoding="utf-8"))["clients"]
    assert [c["secret"] for c in clients if c["clientId"] == "zta-approve"] == ["${APPROVAL_CLIENT_SECRET}"]
    keycloak = yaml.safe_load((REPO / "docker-compose.yml").read_text(encoding="utf-8"))["services"]["keycloak"]
    said = [part.replace("$$", "$") for part in keycloak["entrypoint"] + keycloak["command"]]
    said[2] = said[2].replace("exec /opt/keycloak/bin/kc.sh", 'echo "$APPROVAL_CLIENT_SECRET"; echo')
    done = subprocess.run(said, env={"PATH": os.environ["PATH"], "APPROVAL_CLIENT_SECRET": given}, capture_output=True,
                          text=True, timeout=30, check=True)
    secret, arguments = done.stdout.splitlines()
    assert (secret == given) if given else re.fullmatch(r"[0-9a-f-]{36}", secret)
    assert arguments.split() == keycloak["command"]
