"""The email MCP server: sends one approved email inside the organisation.

Its secrets come with its own Vault identity (AppRole zta-email): the SMTP login (secret/data/zta/smtp) and a
database login that may read one approval's signatures and spend it (zta_approval_consumer: the functions
approval_signatures and consume_approval, no table). Before anything is sent:
1. the tool token must carry an approval grant and the digest of the approved arguments, and the arguments this
   server received must have exactly that digest (a changed recipient, subject or body is refused);
2. OPA is asked once more (outside the organisation, header injection, sizes);
3. every approver in the grant must have signed exactly this email with their passkey, on the approval page
   (services/passkeys.py, ADR 0038). This server checks the signatures itself, so nobody on the way here is believed;
4. the grant is spent in Postgres: it must exist, be this user's, for send_email with these arguments, unused and
   unexpired (services/approval_grants.py). A second send with the same approval, with any token, is refused.
"""
from __future__ import annotations

import smtplib
import ssl
from email.message import EmailMessage

import logfire
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError

from services import approval_grants, config, passkeys, policy, secrets
from services.db import Scope
from services.observability import Standalone, content_attrs
from services.tool_args import DEFAULT_SUBJECT, Body, EmailAddress, Subject

from . import common

mcp = FastMCP("zta-email", instructions="Sends approved email inside one tenant. Identity comes from the tool token only.")


THIS_MACHINE = {"localhost", "127.0.0.1", "::1"}


def _connect(mail: secrets.Smtp) -> smtplib.SMTP:
    """The connection to the mail server. To another machine it is encrypted, and the server's certificate is checked,
    before the login or a word of the email goes out (ADR 0043)."""
    if mail.host in THIS_MACHINE:
        return smtplib.SMTP(mail.host, mail.port, timeout=10)
    trusted = ssl.create_default_context(cafile=config.SMTP_CA_FILE or None)
    if config.SMTP_TLS == "tls":
        return smtplib.SMTP_SSL(mail.host, mail.port, timeout=10, context=trusted)
    smtp = smtplib.SMTP(mail.host, mail.port, timeout=10)
    try:
        smtp.starttls(context=trusted)
    except BaseException:
        smtp.close()
        raise
    return smtp


def deliver_email(scope: Scope, to: str, subject: str, body: str) -> str:
    """Sends one email. Only ever called after policy.decide() and the approvals said yes. The SMTP settings
    (and login, with Vault) come from services/secrets.py."""
    mail = secrets.smtp()
    # Recipient, subject and body are content: digests unless TRACE_CONTENT=on (F12).
    with logfire.span("tool send_email", user=scope.user, **content_attrs(to=to, subject=subject, body=body)):
        msg = EmailMessage()
        msg["From"] = "assistant@platform.test"
        msg["To"] = to
        msg["Subject"] = subject
        msg.set_content(body)
        with logfire.span("smtp send via {host}:{port}", host=mail.host, port=mail.port):
            try:
                connection = _connect(mail)
            except (ssl.SSLError, smtplib.SMTPNotSupportedError) as exc:
                raise ToolError(f"Not sent (mail_not_encrypted): no encrypted connection to {mail.host} with a valid "
                                f"certificate for that name ({type(exc).__name__}).") from exc
            with connection as smtp:
                if mail.username:
                    smtp.login(mail.username, mail.password or "")
                smtp.send_message(msg)
        return f"Email sent to {to}."


@mcp.tool
def send_email(to: EmailAddress, body: Body, subject: Subject = DEFAULT_SUBJECT) -> dict:
    """Send one email inside the organisation. Needs an approved request (the approval id is in the tool token)."""
    caller = common.caller("email", "send_email")
    if not caller.approval:
        raise ToolError("Refused: send_email needs an approved request.")
    args = {"to": to, "subject": subject, "body": body}
    if caller.args_sha256 != approval_grants.args_digest("send_email", args):
        raise ToolError("Refused (approval_mismatch): this email is not the one that was approved.")
    # The policy's own checks once more, here at the tool (no taint labels: the gateway and the agent
    # have them). Anything but "needs approval" means no email.
    decision = policy.decide(tenant=caller.tenant, role=caller.role, user=caller.user, tool="send_email",
                             args={"to": to, "subject": subject, "body": body})
    if decision.verdict != "approve":
        raise ToolError(f"Refused by policy ({decision.rule}): {decision.reason}")
    if config.EMAIL_PASSKEYS and (problem := passkeys.problem(caller, approval_id=caller.approval, args=args)):
        raise ToolError(f"Refused (approval_unsigned): {problem}.")
    spent = approval_grants.consume(caller, approval_id=caller.approval, tool="send_email", args=args, login="email")
    if spent != "ok":
        raise ToolError(f"Refused (approval_{spent}): {approval_grants.REFUSALS.get(spent, spent)}.")
    return {"text": deliver_email(caller, to, subject, body)}


def http_app():
    return common.http_app(mcp)


app = Standalone(http_app(), "zta-mcp-email")
