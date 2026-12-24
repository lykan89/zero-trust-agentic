"""Test code for semgrep/identity-from-request.yaml. Semgrep reads these files; nothing runs them."""
from uuid import UUID

from pydantic import BaseModel, Field

from services.api.main import Context, api
from services.auth.models import Strict
from services.tool_args import ToolArgs


class ChatRequest(BaseModel):
    # ok: identity-from-request
    message: str = Field(min_length=1)
    # ruleid: identity-from-request
    tenant: str
    # ruleid: identity-from-request
    role: str = "customer"


class SignIn(Strict):
    # ruleid: identity-from-request
    user_id: str | None = None


class SearchArgs(ToolArgs):
    # ok: identity-from-request
    query: str
    # ruleid: identity-from-request
    organisation: str


class TokenResponse(Strict):
    # ok: identity-from-request
    tenant: str


@api.get("/tickets")
# ruleid: identity-from-request
def tickets(ctx: Context, tenant: str = "foodcart"):
    return ctx, tenant


@api.get("/tickets/{ticket_id}")
# ok: identity-from-request
def ticket(ticket_id: UUID, ctx: Context):
    return ticket_id, ctx.tenant


# ok: identity-from-request
def helper(tenant: str, role: str):
    return tenant, role
