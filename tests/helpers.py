"""Small helpers shared by test files (fixtures live in conftest.py)."""
import json
import subprocess
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import psycopg
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from pydantic import Field

from services import config, db, policy
from services.auth import tickets
from services.auth.models import SecurityContext
from services.mcp_servers.common import ToolCaller

REPO = Path(__file__).resolve().parents[1]

# seed/004_users.sql: one person per role in each tenant (admin: the platform admin), password "<username>-demo"
DEMO_USERS = {  # username: (tenant, role)
    "tom": ("foodcart", "manager"), "hana": ("foodcart", "hr"), "ben": ("foodcart", "tl"),
    "alice": ("foodcart", "developer"), "bob": ("foodcart", "customer"), "ada": ("foodcart", "admin"),
    "murray": ("quickcart", "manager"), "nina": ("quickcart", "hr"), "raj": ("quickcart", "tl"),
    "liam": ("quickcart", "developer"), "sofia": ("quickcart", "customer"), "omar": ("quickcart", "admin"),
}
USER_FOR = {(tenant, role): user for user, (tenant, role) in DEMO_USERS.items()}  # ("foodcart", "hr") -> "hana"
DEMO_PASSWORDS = {user: f"{user}-demo" for user in DEMO_USERS}


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def security_context(user="alice", tenant="foodcart", role="developer") -> SecurityContext:
    """What the API edge builds from a verified token, with a run ticket that outlasts the whole suite: test files make
    their people when they are loaded."""
    ctx = SecurityContext(user=user, tenant=tenant, role=role, display_name=user.title(), token_id=uuid.uuid4(),
                          expires_at=datetime.now(timezone.utc) + timedelta(minutes=30))
    return ctx.model_copy(update={"ticket": tickets.issue(ctx, seconds=7200)})


def with_ticket_of(ctx: SecurityContext, there: SecurityContext) -> SecurityContext:
    """ctx's run as it goes on after somebody else approved something: that person is there, ctx's isn't."""
    return ctx.model_copy(update={"ticket": there.ticket})


@contextmanager
def act_as(conn, role: str) -> Iterator[None]:
    """The block runs as a group role, and nothing of it stays: the owner is no superuser (ADR 0033), so it joins the
    role first, and that must not outlive the test."""
    name = psycopg.sql.Identifier(role)
    with conn.transaction(force_rollback=True):
        conn.execute(psycopg.sql.SQL("GRANT {} TO CURRENT_USER WITH SET TRUE").format(name))
        conn.execute(psycopg.sql.SQL("SET LOCAL ROLE {}").format(name))
        yield


def someone(tenant: str, role: str) -> SecurityContext:
    """The person with this role in the tenant: a demo user, or one that throwaway_accounts() made."""
    return security_context(USER_FOR.get((tenant, role), f"{role}-{tenant}"), tenant, role)


@contextmanager
def throwaway_accounts(tenant: str, *roles: str) -> Iterator[None]:
    """One account per role in a made-up tenant, removed afterwards. Only people in the directory get tool tokens."""
    names = [f"{role}-{tenant}" for role in roles]
    with psycopg.connect(config.DATABASE_URL) as conn:
        for name, role in zip(names, roles, strict=True):
            conn.execute("INSERT INTO app_users (username, tenant, role, display_name) VALUES (%s, %s, %s, %s)",
                         (name, tenant, role, name))
    try:
        yield
    finally:
        with psycopg.connect(config.DATABASE_URL) as conn:
            conn.execute("DELETE FROM app_users WHERE username = ANY(%s)", (names,))


def as_tool_server(ctx: SecurityContext, server: str) -> ToolCaller:
    """The same person as the tool server `server` knows them: from a verified tool token, with its scope proof."""
    return ToolCaller(tenant=ctx.tenant, role=ctx.role, user=ctx.user, agent_id="support-assistant", approval="",
                      args_sha256="", token_id="", scope_proof=db.scope_proof(ctx, server, 60))


def tool_rows(ctx: SecurityContext, server: str, sql: str, params: tuple = ()) -> list[tuple]:
    """What the tool server `server` ("kb-search" or "tickets") reads for this person. With Vault on, the API's own
    login reads no article and no ticket text (B-312), so a test about them asks the way the tools do."""
    return db.scoped_rows(as_tool_server(ctx, server), sql, params, login=server)


class Steps(BaseChatModel):
    """A model that makes these tool calls in order, whatever it is told, then answers. A step is (tool, arguments),
    a list of them (several calls in one reply) or a function of the messages so far that returns either. `seen` keeps the messages of every call it got, so a test
    can check exactly what a model was given."""
    steps: list[Any] = Field(default_factory=list)
    answer: str | Callable[[list[BaseMessage]], str] = "Done."
    seen: list[list[BaseMessage]] = Field(default_factory=list)

    @property
    def _llm_type(self) -> str:
        return "steps"

    def bind_tools(self, tools, **kwargs):
        return self

    def _generate(self, messages, stop=None, run_manager=None, **kwargs) -> ChatResult:
        self.seen.append(list(messages))
        last_human = max((i for i, m in enumerate(messages) if isinstance(m, HumanMessage)), default=0)
        step = sum(isinstance(m, AIMessage) for m in messages[last_human:])
        if step < len(self.steps):
            made = self.steps[step]
            made = made(messages) if callable(made) else made
            message = AIMessage(content="", tool_calls=[
                {"name": name, "args": args, "id": f"step_{uuid.uuid4().hex[:8]}", "type": "tool_call"}
                for name, args in (made if isinstance(made, list) else [made])])
        else:
            message = AIMessage(content=self.answer(messages) if callable(self.answer) else self.answer)
        return ChatResult(generations=[ChatGeneration(message=message)])


def policy_differences(folder: Path = REPO / "policy") -> list[str]:
    """Files in policy/ that the running policy engine does not hold as they are on disk. On Windows it does not notice
    a changed file, so after a branch switch it goes on deciding by the other branch's rules."""
    r = policy._client.get("/v1/policies")
    r.raise_for_status()
    loaded = {m["id"].rsplit("/", 1)[-1]: m["raw"].replace("\r\n", "\n") for m in r.json()["result"]}
    on_disk = {p.name: p.read_text(encoding="utf-8") for p in folder.glob("*.rego")}
    names = {n for n in loaded.keys() | on_disk.keys() if loaded.get(n) != on_disk.get(n)}
    if policy.query("tables") != json.loads((folder / "data.json").read_text(encoding="utf-8"))["tables"]:
        names.add("data.json")
    return sorted(names)


def as_superuser(sql: str) -> None:
    """Inside the database's container, the only place where the superuser can log in: nobody knows its password."""
    done = subprocess.run(["docker", "compose", "exec", "-T", "postgres", "psql", "-q", "-v", "ON_ERROR_STOP=1",
                           "-U", "postgres", "-d", "zta", "-c", sql],
                          cwd=REPO, capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stderr


def take_forbidden_rights_back() -> None:
    """Undo what test_database_owner gives the runtime roles. The migration refuses such a role, so when a run was
    killed in between, the next one has to call this before it migrates."""
    with psycopg.connect(config.DATABASE_URL) as conn:
        left = [drop for (drop,) in conn.execute(
            "SELECT format('DROP TABLE public.%I', tablename) FROM pg_tables "
            "WHERE schemaname = 'public' AND starts_with(tablename, 'test_of_zta_') "
            "UNION ALL SELECT 'DROP SCHEMA test_owned CASCADE' FROM pg_namespace WHERE nspname = 'test_owned' "
            "UNION ALL SELECT 'DROP ROLE above_the_rules' FROM pg_roles WHERE rolname = 'above_the_rules'")]
    if left:
        as_superuser("; ".join(left))
