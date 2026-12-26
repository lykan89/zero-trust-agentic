"""Which model may be sent a text (ADR 0032, B-143).

The labels (labels.py) used to be checked before a tool ran and never before text went to the model, so a ticket or a
salary sheet reached whatever company runs the chat model. Now a graph gets its model from Models.for_text(), which asks
the policy (rule model_call in policy/zta.rego) with the labels of exactly the text about to be sent:

- nothing confidential in it: the main model (OPENAI_*), as before;
- something confidential: the main model only if whoever runs the app says it may have such text (OPENAI_CLEARED_FOR),
  or else the trusted model: one they run themselves (TRUSTED_MODEL_*) or the Bedrock model in their own AWS account;
- no model that may: nothing is sent, and the run ends with an answer that says why.

What the person typed or pasted has no label: nobody but them knows what it is.
"""
from __future__ import annotations

from dataclasses import dataclass

from langchain_core.language_models.chat_models import BaseChatModel

from services import audit, config, policy
from services.auth.models import SecurityContext

from .model import get_model, get_trusted_model, trusted_model_name
from .supervisor import thread_id

ADVICE = ("Ask an administrator to set up a trusted model, or start a new conversation for a question that needs "
          "nothing confidential.")


def _main_cleared_for() -> str:
    """The scripted model runs in this process: nothing leaves."""
    return "confidential" if config.MODEL_PROVIDER == "scripted" else config.OPENAI_CLEARED_FOR


def no_model_for_confidential_text() -> bool:
    """True when every question about a ticket or a confidential section will end without an answer."""
    return _main_cleared_for() != "confidential" and not trusted_model_name()


@dataclass(frozen=True)
class Candidate:
    id: str              # what the policy answers with: "main" or "trusted"
    name: str
    cleared_for: str     # "public" or "confidential"
    model: BaseChatModel


class Models:
    """The models one graph may use, and the only way to one of them: for_text() asks the policy first, with the labels
    of exactly the text that would be sent (ADR 0032, B-143)."""

    def __init__(self, main: BaseChatModel | None = None):
        self._main, self._trusted = main or get_model(), get_trusted_model()

    def candidates(self) -> list[Candidate]:
        """In the order they are used: the main one whenever it may have the text."""
        found = [Candidate("main", config.MODEL_NAME, _main_cleared_for(), self._main)]
        if self._trusted is not None:
            found.append(Candidate("trusted", trusted_model_name(), "confidential", self._trusted))
        return found

    def for_text(self, ctx: SecurityContext, sensitive: list[dict]) -> tuple[Candidate | None, dict]:
        """(the model to use, {}), or (None, how the run ends) when no model may be sent a text with these confidential
        items. Either way the audit trail has it: which confidential items, and which model got them."""
        candidates = self.candidates()
        decision = policy.model_call(tenant=ctx.tenant, role=ctx.role, user=ctx.user, sensitive=sensitive,
                                     models=[{"id": c.id, "cleared_for": c.cleared_for} for c in candidates])
        chosen = next((c for c in candidates if c.id in decision.models), None)
        items = {"items": [i["id"] for i in sensitive][:50], "count": len(sensitive), "rule": decision.rule}
        if chosen is None:
            audit.record(ctx, "model.refused", {"models": [c.name for c in candidates]} | items, thread_id=thread_id(),
                         required=False)   # the text stays here either way
            reason = f"Stopped: {decision.reason}"
            return None, {"status": "not_cleared",
                          "end_reason": f"{reason} {ADVICE}" if decision.rule == "model_not_cleared" else reason}
        if sensitive:
            audit.record(ctx, "model.confidential", {"model": chosen.name, "which": chosen.id} | items,
                         thread_id=thread_id())
        return chosen, {}
