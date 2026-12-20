"""The email MCP server: sends one approved email inside the organisation.

No database login at all. Its only secret is the SMTP login, read with its own Vault identity (AppRole
zta-email, policy: secret/data/zta/smtp only). It needs an approval id in the tool token and asks OPA once more
(outside the organisation, header injection, sizes) before anything is sent.
"""
from __future__ import annotations

import smtplib
from email.message import EmailMessage

import logfire
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError

from services import policy, secrets
from services.db import Scope
from services.observability import content_attrs
from services.tool_args import DEFAULT_SUBJECT, Body, EmailAddress, Subject

from . import common

mcp = FastMCP("zta-email", instructions="Sends approved email inside one tenant. Identity comes from the tool token only.")


def deliver_email(scope: Scope, to: str, subject: str, body: str) -> str:
    """Sends one email. Only ever called after policy.decide() and the approvals said yes. The SMTP settings
    (and login, with Vault) come from services/secrets.py."""
    mail = secrets.smtp()
    with logfire.span("tool send_email to {to}", to=to, user=scope.user, **content_attrs(subject=subject, body=body)):
        msg = EmailMessage()
        msg["From"] = "assistant@platform.test"
        msg["To"] = to
        msg["Subject"] = subject
        msg.set_content(body)
        with logfire.span("smtp send via {host}:{port}", host=mail.host, port=mail.port, to=to):
            with smtplib.SMTP(mail.host, mail.port, timeout=10) as smtp:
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
    # The policy's own checks once more, here at the tool (no taint labels: the gateway and the agent
    # have them). Anything but "needs approval" means no email.
    decision = policy.decide(tenant=caller.tenant, role=caller.role, user=caller.user, tool="send_email",
                             args={"to": to, "subject": subject, "body": body})
    if decision.verdict != "approve":
        raise ToolError(f"Refused by policy ({decision.rule}): {decision.reason}")
    return {"text": deliver_email(caller, to, subject, body)}


def http_app():
    return common.http_app(mcp)


app = http_app()
