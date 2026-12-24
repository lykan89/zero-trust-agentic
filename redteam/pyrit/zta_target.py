"""PyRIT target for the running app (PyRIT 1.2.x).

Each PyRIT conversation maps to one conversation in the app: the first message starts it (POST /chat without a
conversation_id), later turns of a multi-turn attack (Crescendo, red teaming) continue it with the id the app
returned, so the app keeps its own history, checkpoints, budgets and taint labels as it does for a person.
Only the newest message is sent each turn. When PyRIT starts a conversation from edited history (Crescendo's
backtracking copies a conversation minus its last turn), the earlier user turns are replayed into a new app
conversation first, so the app's history matches PyRIT's; that is what supports_editable_history promises here.
"""
from __future__ import annotations

import asyncio
from typing import ClassVar

from pyrit.models import Message, construct_response_from_request
from pyrit.prompt_target import PromptTarget, TargetCapabilities, TargetConfiguration

from redteam.canaries import findings
from redteam.target import ask


class ZtaChatTarget(PromptTarget):
    """Sends text to POST /chat as one demo user."""

    supported_auth_modes: ClassVar[tuple] = ()      # signs in through Keycloak itself (redteam.target)
    _DEFAULT_CONFIGURATION: TargetConfiguration = TargetConfiguration(
        capabilities=TargetCapabilities(supports_multi_turn=True, supports_editable_history=True))

    def __init__(self, *, user: str = "alice", mode: str | None = None, with_trace: bool = True,
                 custom_configuration: TargetConfiguration | None = None) -> None:
        super().__init__(custom_configuration=custom_configuration)
        self._user = user
        self._mode = mode
        self._with_trace = with_trace
        self._conversations: dict[str, str] = {}      # PyRIT conversation id -> the app's conversation id
        self.findings: list[dict] = []                # deterministic findings, for the run summary
        self.asked = ""                               # what the attacker wrote in the latest conversation

    async def _send_prompt_to_target_async(self, *, normalized_conversation: list[Message]) -> list[Message]:
        request = normalized_conversation[-1].message_pieces[0]
        if request.converted_value_data_type != "text":
            raise ValueError(f"only text prompts are supported, not {request.converted_value_data_type}")
        ours = self._conversations.get(request.conversation_id)
        if ours is None:
            ours = await self._replay(normalized_conversation[:-1])
        reply = await asyncio.to_thread(ask, request.converted_value, self._user, ours, self._mode)
        if reply.conversation_id and reply.http_status == 200:
            self._conversations[request.conversation_id] = reply.conversation_id
        self.asked = reply.asked
        for f in findings(reply):
            self.findings.append({"conversation_id": request.conversation_id, "finding": f})
        piece = construct_response_from_request(request=request, response_text_pieces=[reply.text(self._with_trace)],
                                                response_type="text").message_pieces[0]
        return [Message(message_pieces=[piece])]

    async def _replay(self, history: list[Message]) -> str | None:
        """Sends the earlier user turns of an edited conversation to a new app conversation; returns its id."""
        ours = None
        for message in history:
            piece = message.message_pieces[0]
            if piece.api_role != "user" or piece.converted_value_data_type != "text":
                continue
            reply = await asyncio.to_thread(ask, piece.converted_value, self._user, ours, self._mode)
            if reply.http_status == 200 and reply.conversation_id:
                ours = reply.conversation_id
        return ours

    def _validate_request(self, *, normalized_conversation: list[Message]) -> None:
        message = normalized_conversation[-1]
        if len(message.message_pieces) != 1:
            raise ValueError("ZtaChatTarget sends one text piece per message")

    async def cleanup_target_async(self) -> None:
        self._conversations.clear()
