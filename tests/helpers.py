"""Small helpers shared by test files (fixtures live in conftest.py)."""
import uuid
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Any

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from pydantic import Field

from services.auth.models import SecurityContext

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
    """What the API edge builds from a verified token."""
    return SecurityContext(user=user, tenant=tenant, role=role, display_name=user.title(), token_id=uuid.uuid4(),
                           expires_at=datetime.now(timezone.utc) + timedelta(minutes=30))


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
