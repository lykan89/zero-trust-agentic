"""Finding 25 of the outside audit (B-190 to B-192, ADR 0043): who can listen between two machines.

Emails: a mail server on another machine gets the login and the email only over an encrypted connection, and only when
its certificate is for its name. The stand-in server below speaks real SMTP and real TLS and writes down what it was
sent, and whether it came encrypted.

The cloud files (read, nothing here runs on AWS): the load balancer speaks HTTPS to every pod it reaches, each such pod
has a key of its own, and pods on different machines talk through WireGuard.
"""
import base64
import re
import socket
import ssl
import threading
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from services import config, secrets
from services.mcp_servers import email_sender
from tests.attacks.test_security_review import ROOT, _pods, _rendered_chart
from tests.helpers import someone

HOST = "mail.foodcart.example"


# ------------------------------------------------------------------ a mail server on another machine

def certificate(folder, name: str, days: int = 7):
    """A self-signed certificate like the ones infra/session/app.tf makes. Returns the two files' paths."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    start = datetime.now(timezone.utc) - timedelta(days=8)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(start)
            .not_valid_after(start + timedelta(days=8 + days))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
            .sign(key, hashes.SHA256()))
    files = folder / f"{name}.crt", folder / f"{name}.key"
    files[0].write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    files[1].write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return files


class MailServer:
    """One connection after the other. `heard`: (what the client sent, whether it was encrypted)."""

    def __init__(self, files=None, *, starttls: bool = True, refuses: bool = False, from_the_start: bool = False):
        self.heard: list[tuple[str, bool]] = []
        self.offers, self.refuses, self.from_the_start, self.tls = starttls, refuses, from_the_start, None
        if files:
            self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.tls.load_cert_chain(*files)
        self.socket = socket.create_server(("127.0.0.1", 0))
        self.port = self.socket.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                connection, _ = self.socket.accept()
            except OSError:
                return   # closed: the test is over
            connection.settimeout(5)
            try:
                self._talk(connection)
            except OSError:   # the client hung up, or refused the certificate
                pass
            finally:
                connection.close()

    def _talk(self, connection):
        encrypted = self.from_the_start
        if encrypted:
            connection = self.tls.wrap_socket(connection, server_side=True)
        connection.sendall(b"220 mail\r\n")
        lines = connection.makefile("rb")
        while line := lines.readline():
            text = line.decode().rstrip("\r\n")
            self.heard.append((text, encrypted))
            command = text.split(" ")[0].upper()
            if command == "STARTTLS" and self.refuses:
                connection.sendall(b"454 not now\r\n")
            elif command == "STARTTLS" and self.tls:
                connection.sendall(b"220 go\r\n")
                connection, encrypted = self.tls.wrap_socket(connection, server_side=True), True
                lines = connection.makefile("rb")
            elif command == "DATA":
                connection.sendall(b"354 go\r\n")
                while (line := lines.readline()) not in (b".\r\n", b""):
                    self.heard.append((line.decode().rstrip("\r\n"), encrypted))
                connection.sendall(b"250 taken\r\n")
            elif command == "EHLO":
                more = b"250-STARTTLS\r\n" if self.offers and not encrypted else b""
                connection.sendall(b"250-mail\r\n" + more + b"250 AUTH PLAIN\r\n")
            elif command == "AUTH":
                connection.sendall(b"235 in\r\n")
            elif command == "QUIT":
                connection.sendall(b"221 bye\r\n")
                return
            else:
                connection.sendall(b"250 ok\r\n")

    def in_clear(self) -> list[str]:
        return [text for text, encrypted in self.heard if not encrypted]

    def got(self, what: str) -> bool:
        return any(what in text for text, _ in self.heard)


@pytest.fixture
def mail_server(monkeypatch, tmp_path):
    """Starts a stand-in server and sends the email server there, by a name that isn't this machine's."""
    running = []
    real = socket.getaddrinfo
    monkeypatch.setattr(socket, "getaddrinfo",
                        lambda host, *a, **k: real("127.0.0.1" if host == HOST else host, *a, **k))

    def start(*, name: str = HOST, trusted: bool = True, days: int = 7, host: str = HOST, **how) -> MailServer:
        files = certificate(tmp_path, name, days)
        server = MailServer(files, **how)
        running.append(server)
        mail = secrets.Smtp(host, server.port, "zta-assistant", "the-smtp-password")
        monkeypatch.setattr(secrets, "smtp", lambda: mail)
        monkeypatch.setattr(config, "SMTP_CA_FILE", str(files[0]) if trusted else "", raising=False)
        return server

    yield start
    for server in running:
        server.socket.close()


def send():
    alice = someone("foodcart", "developer")
    return email_sender.deliver_email(alice, "bob@foodcart.test", "Report", "the figures of this month")


PASSWORD = base64.b64encode(b"\0zta-assistant\0the-smtp-password").decode()


def test_an_email_and_the_login_leave_this_machine_encrypted(mail_server):
    server = mail_server()
    assert send() == "Email sent to bob@foodcart.test."
    assert server.got(PASSWORD) and server.got("the figures of this month")
    assert [text.split(" ")[0].upper() for text in server.in_clear()] == ["EHLO", "STARTTLS"]


def test_a_mail_server_that_speaks_tls_from_the_first_byte(mail_server, monkeypatch):
    monkeypatch.setattr(config, "SMTP_TLS", "tls", raising=False)
    server = mail_server(from_the_start=True)
    send()
    assert server.got("the figures of this month") and server.in_clear() == []


@pytest.mark.parametrize("how", [
    {"starttls": False},                       # someone in between took the offer out of the answer
    {"refuses": True},                         # offered, and then not done
    {"trusted": False},                        # a certificate nobody vouches for: someone in between has their own
    {"name": "mail.attacker.example"},         # trusted, but another server's
    {"days": -1},                              # ran out yesterday
], ids=["no encryption offered", "encryption refused", "unknown certificate", "another server's certificate",
        "expired certificate"])
def test_without_checked_encryption_nothing_is_sent(mail_server, how):
    server = mail_server(**how)
    with pytest.raises(email_sender.ToolError, match=r"^Not sent \(mail_not_encrypted\)"):
        send()
    assert not any(server.got(what) for what in (PASSWORD, "AUTH", "MAIL FROM", "figures"))


@pytest.mark.parametrize("host", ["localhost", "127.0.0.1"])
def test_on_this_machine_nothing_is_in_between(mail_server, host):
    """Mailpit from docker-compose, on this machine's own address."""
    server = mail_server(host=host, starttls=False)
    assert send() == "Email sent to bob@foodcart.test."
    assert server.got("the figures of this month")


@pytest.mark.parametrize("value", ["off", "none", "no"])
def test_no_setting_switches_the_encryption_off(value):
    with pytest.raises(ValueError):
        config.Settings(_env_file=None, SMTP_TLS=value)
    assert config.Settings(_env_file=None, SMTP_TLS="").SMTP_TLS == "starttls"


# ------------------------------------------------------------------ the cloud files

BEHIND_THE_BALANCER = {"ui": 8501, "keycloak": 8443, "approval-page": 8517}
WITH_A_KEY = {*BEHIND_THE_BALANCER, "mailpit"}


def _terraform(name: str) -> str:
    return (ROOT / "infra/session" / name).read_text(encoding="utf-8")


def _blocks(text: str, start: str) -> list[str]:
    """Every top-level block that begins with `start`, up to the closing brace at the start of a line."""
    return re.findall(rf"^{re.escape(start)}.*?^}}", text, flags=re.MULTILINE | re.DOTALL)


@pytest.fixture(scope="module")
def chart() -> list[dict]:
    return _rendered_chart("--set", "webResearch.enabled=true", "--set", "targetGroups.ui=a",
                           "--set", "targetGroups.keycloak=b", "--set", "targetGroups.approvalPage=c")


def test_the_load_balancer_speaks_https_to_every_pod_it_reaches(chart):
    groups = _blocks(_terraform("alb.tf"), 'resource "aws_lb_target_group"')
    assert len(groups) == 3
    for group in groups:
        assert re.findall(r'protocol\s*= "(\w+)"', group) == ["HTTPS", "HTTPS"], group   # the traffic, the health check
    assert {int(p) for g in groups for p in re.findall(r"\n  port\s*= (\d+)", g)} == set(BEHIND_THE_BALANCER.values())
    # Its security group, the nodes' and the network rules let it reach those ports and no other.
    ports = "{ ui = 8501, keycloak = 8443, approval-page = 8517 }"
    assert _terraform("alb.tf").count(f"for_each = {ports}") == 2
    let_in = [(d["metadata"]["name"].removeprefix("flows-"), p["port"])
              for d in chart if d["kind"] == "NetworkPolicy" for rule in d["spec"].get("ingress") or []
              if any("ipBlock" in who for who in rule["from"]) for p in rule["ports"]]
    assert sorted(let_in) == sorted(BEHIND_THE_BALANCER.items())
    bound = {d["spec"]["serviceRef"]["name"]: d["spec"]["serviceRef"]["port"] for d in chart
             if d["kind"] == "TargetGroupBinding"}
    assert bound == BEHIND_THE_BALANCER


def test_those_pods_serve_https_with_a_key_of_their_own(chart):
    pods = _pods(chart)
    holders: dict[str, set] = {}
    for name, pod in pods.items():
        for volume in pod.get("volumes", []):
            secret = volume.get("secret", {})
            files = [item["key"] for item in secret.get("items", [{"key": "tls.key"}])]   # no "items": every file
            if secret.get("secretName", "").startswith("tls-") and "tls.key" in files:
                holders.setdefault(secret["secretName"], set()).add(name)
    assert holders == {f"tls-{name}": {name} for name in WITH_A_KEY}
    [ui], [page], [keycloak] = (pods[name]["containers"] for name in ("ui", "approval-page", "keycloak"))
    crt, key = "/var/run/zta/tls/tls.crt", "/var/run/zta/tls/tls.key"
    assert f"--server.sslCertFile {crt} --server.sslKeyFile {key}" in ui["command"][-1]
    assert f"--ssl-certfile {crt} --ssl-keyfile {key}" in page["command"][-1]
    env = {e["name"]: e.get("value") for e in keycloak["env"]}
    assert (env["KC_HTTPS_CERTIFICATE_FILE"], env["KC_HTTPS_CERTIFICATE_KEY_FILE"]) == (crt, key)
    # With a certificate Keycloak's health port speaks HTTPS as well: asked in HTTP, it would never be ready.
    assert [keycloak[probe]["httpGet"]["scheme"] for probe in ("startupProbe", "readinessProbe")] == ["HTTPS"] * 2
    app = _terraform("app.tf")
    [keys] = _blocks(app, 'resource "tls_private_key" "pod"')
    assert set(re.findall(r'"([\w-]+)"', keys.split("toset(")[1].split(")")[0])) == WITH_A_KEY


def test_the_mail_server_in_the_cluster_takes_nothing_in_clear(chart):
    pods = _pods(chart)
    [mailpit], [email] = pods["mailpit"]["containers"], pods["mcp-email"]["containers"]
    assert "--smtp-require-starttls" in mailpit["args"]
    assert not [arg for arg in mailpit["args"] if arg.startswith("--smtp-auth-allow-insecure")]
    assert "--smtp-disable-rdns" in mailpit["args"]   # it may ask no name server, and waited 2 s for each email (B-295)
    # The email server trusts that one certificate, and holds the certificate only: not the mail server's key.
    env = {e["name"]: e.get("value") for e in email["env"]}
    assert env["SMTP_CA_FILE"] == "/var/run/zta/mail/tls.crt" and "SMTP_TLS" not in env
    [ca] = [v["secret"] for v in pods["mcp-email"]["volumes"] if v["name"] == "mail-ca"]
    assert ca["secretName"] == "tls-mailpit" and ca["items"] == [{"key": "tls.crt", "path": "tls.crt"}]


def test_pods_on_different_machines_talk_through_wireguard():
    [cilium] = _blocks(_terraform("cilium.tf"), 'resource "helm_release" "cilium"')
    assert re.search(r'encryption\s*= \{ enabled = true, type = "wireguard" \}', cilium)
