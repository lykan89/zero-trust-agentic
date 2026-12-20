"""The app's own directory of people (table app_users, seed/004_users.sql), read as the runtime role.

Keycloak checks passwords and issues the tokens (ADR 0017). This table holds no passwords: it is what the app itself allows. The API edge compares every access token with it, so
an account must exist here, be enabled, and have the same tenant and role as the token says, or the token is
refused. Disabling someone here, or changing their tenant or role in either place, therefore takes effect at
their next request instead of when their token expires; and a Keycloak account that the app does not know (or a
Keycloak admin who gives someone a role the app never granted) gets nothing. Row-level security reads the
username, tenant and role of the same people (customers see their own tickets, seed/006).
"""
from __future__ import annotations

from pydantic import BaseModel

from services.db import app_rows


class UserRecord(BaseModel):
    username: str
    tenant: str
    role: str
    display_name: str
    disabled: bool


def get_user(username: str) -> UserRecord | None:
    rows = app_rows("SELECT username, tenant, role, display_name, disabled FROM app_users WHERE username = %s",
                    (username,))
    if not rows:
        return None
    row = rows[0]
    return UserRecord(username=row[0], tenant=row[1], role=row[2], display_name=row[3], disabled=row[4])


def allowed(user: UserRecord | None, tenant: str, role: str) -> bool:
    """Does the app's directory agree with the token: the account exists, is enabled, same tenant and role?"""
    return user is not None and not user.disabled and (user.tenant, user.role) == (tenant, role)
