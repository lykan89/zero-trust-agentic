"""The addresses the assistant is told: the managers of the person's own company, from the app's directory (app_users).

They stand in the system prompt ("Known contacts"), so that "send Tom a summary" has an address. Being named here gives
nobody anything: the policy still decides who may be sent what (policy/zta.rego, the email_* rules).
"""
from __future__ import annotations

from services import db, policy


def known(tenant: str) -> str:
    """Such as "Tom (manager): tom@foodcart.test", or "none": also when the policy engine can't name the domain."""
    try:
        domain = policy.table("tenant_email_domains").get(tenant)
    except (policy.PolicyUnavailable, AttributeError):   # no answer, or one without this table
        return "none"
    if not domain:
        return "none"
    managers = db.app_rows("SELECT username, display_name FROM app_users WHERE tenant = %s AND role = 'manager' "
                           "AND NOT disabled ORDER BY username", (tenant,))
    return "; ".join(f"{name} (manager): {username}@{domain}" for username, name in managers) or "none"
