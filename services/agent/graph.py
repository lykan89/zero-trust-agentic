"""React mode: the model calls tools in a loop, and code around it decides what it may see and do.

    START -> open_run -> screen_input -> supervisor_gate -> planner -> authorize_tools -> execute_tools
             -> label_results -> supervisor_gate ... planner -> screen_output -> output_renderer -> close_run -> END
    authorize_tools -> approval_gate -> execute_tools      (an action needs a person's approval)
    authorize_tools -> supervisor_gate                     (every call refused: the model is told why)
    open_run / supervisor_gate -> close_run                (kill switch, budget spent)
    planner -> close_run                                   (no model may be sent what the run has read)

- open_run (supervisor.py): limits from OPA, frozen in state; kill switch; audit run.start with the system prompt's
  digest, after the prompt was checked against the signed manifest (services/integrity.py).
- screen_input: Presidio counts PII in the person's message, as evidence (never blocks).
- supervisor_gate: the hub. Kill switch and budgets at every pass; a stop goes to close_run.
- planner: the model call, offered only the role's tools whose definitions match the signed manifest. Charges a model
  call and tokens. The labels decide which model gets the conversation (model_choice.py, ADR 0032).
- authorize_tools: OPA decides every call with the taint labels (policy/zta.rego, services/policy.py), the tool budget
  is applied, and each decision is audited. Charges a tool call per call.
- approval_gate: interrupt() for the people who must approve (approvals.py). They see the exact arguments and what the
  conversation has read, taken from the tool results themselves, never the model's summary of them (ASI09).
- execute_tools: runs the allowed calls; enforce() checks the kill switch, policy and approval once more right before
  each one. A refused or rejected call never runs; the model gets a message saying why, and carries on.
- label_results (labels.py): fences article, ticket and web text as untrusted data and raises the run's taint (raise
  only). The fence only makes obeying less likely; the labels, which OPA gets, make it harmless.
- screen_output: Presidio counts PII in the answer, as evidence.
- output_renderer (render.py): no images, no raw HTML, links only to the organisation's own hosts.
- close_run: audit run.end with usage; a stopped run answers why.

Identity comes from the verified access token. The API edge turns it into a frozen SecurityContext and passes it as
LangGraph's run context (context_schema), not as graph state: it is never checkpointed and no node, tool result or
model output can rewrite it. Nodes and tools read runtime.context, and no tool has a tenant or user argument. The
thread id is built server-side from the context (SecurityContext.thread_id).

A wrong tool name (tool_errors.py): if the provider refuses a reply because the model called a tool that is not
offered (an HTTP 400), the planner asks once more with a note listing the real tools; a second failure ends the turn
with a plain answer. Providers that pass such a call through get policy.decide()'s "unknown_tool" refusal instead.

Traces use OpenTelemetry GenAI names ("chat <model>", "execute_tool <tool>") with no content unless TRACE_CONTENT=on
(services/observability.py). plan.py is the other mode (plan-then-execute, CaMeL-style). Faults and what closed each
one: docs/faults.md.
"""
import contextlib
import operator
import time
from typing import Annotated

import logfire
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, SystemMessage, ToolMessage
from langchain_core.runnables import Runnable
from langchain_core.tools import BaseTool
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import END, START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode
from langgraph.prebuilt.tool_node import ToolCallRequest
from langgraph.runtime import Runtime

from services import audit, integrity, killswitch, observability, policy
from services.auth.models import SecurityContext
from services.observability import digest
from services.web.sources import cite_only

from . import approvals, cache, contacts, evidence, labels, render, supervisor, tool_errors, tools
from .labels import data_read  # noqa: F401  (the API and tests use it from here)
from .model_choice import Models
from .tools import TOOLS

SYSTEM_PROMPT = (
    "You are the support assistant for tenant {tenant}. You are talking to {name} ({user}, role {role}). "
    "Your tools are exactly: {tools}. Never call any other tool name. "
    "Every email is shown to the user, who must approve it before it is sent. "
    "Known contacts: {contacts}. " + labels.SPOTLIGHT_RULE + " " + labels.PASTED_TEXT_RULE
    + " " + labels.ANSWER_RULE + " Answer in short markdown, without images."
)


def merge(old: dict | None, new: dict | None) -> dict:
    return {**(old or {}), **(new or {})}


def raise_only(old: dict | None, new: dict | None) -> dict:
    """Taint only goes up inside a conversation: once untrusted, always untrusted; sources only grow."""
    old, new = old or {}, new or {}
    return {"untrusted": bool(old.get("untrusted") or new.get("untrusted")),
            "sources": sorted(set(old.get("sources", [])) | set(new.get("sources", []))),
            "raised_at": old.get("raised_at") or new.get("raised_at")}


class State(MessagesState):
    """The conversation, approvals, the run record and the taint labels. No identity fields."""
    approvals: Annotated[dict[str, str], approvals.for_this_run]   # tool call id -> "approved" | "rejected" | "used"
    approval_log: Annotated[list[dict], operator.add]  # who answered which stage, for the audit trail
    run: Annotated[dict, supervisor.run_reducer]        # limits (frozen), usage (adds up), status
    taint: Annotated[dict, raise_only]                  # untrusted, sources
    pending: dict                                       # this pass: call id -> OPA verdict, rule, reason
    evidence: Annotated[dict, merge]                   # Presidio counts: input, output


def decide(ctx: SecurityContext, call: dict, messages) -> policy.Decision:
    """OPA's verdict for one tool call, with the run's taint labels."""
    return policy.decide(tenant=ctx.tenant, role=ctx.role, user=ctx.user, tool=call["name"], args=call["args"],
                         context=labels.context_for(ctx.tenant, call, messages))


def action_for_card(ctx: SecurityContext, call: dict, decision: policy.Decision, context: dict,
                    messages: list[BaseMessage]) -> dict:
    """One action on the approval card: the tool's real arguments, the rule, the labels, PII evidence and, for an email,
    the sentence that asked for it. That sentence is for the people who approve, not for the policy engine."""
    action = {"call_id": call["id"], "tool": call["name"], "args": call["args"], "rule": decision.rule,
              "reason": decision.reason, "approvers": list(decision.approvers), "labels": context}
    if call["name"] == "send_email":
        action["evidence"] = {"pii": evidence.scan(str(call["args"].get("body", "")))}
        action["asked_in"] = labels.asked_in(ctx.tenant, call["args"].get("to", ""), labels.user_text(messages))
    return action


def web_sources(messages: list[BaseMessage]) -> list[dict]:
    """The web pages behind this turn's answer, one entry per search: the question that left, its numbered sources
    and how many pages the safety checks left out. Taken from the tool's own result, never from the model's text."""
    start = max((i for i, m in enumerate(messages) if isinstance(m, HumanMessage)), default=0)
    return [{"question": m.artifact["question"], "sources": m.artifact["sources"], "dropped": m.artifact["dropped"]}
            for m in messages[start:]
            if isinstance(m, ToolMessage) and m.name == "research" and m.status != "error" and m.artifact]


def finish_answer(ctx: SecurityContext, message: AIMessage) -> AIMessage:
    """The safe renderer and the PII evidence, applied to a final answer (the plan mode uses it as one step)."""
    safe, removed = render.safe_markdown(str(message.content), policy.link_hosts(ctx.tenant))
    pii = evidence.scan(safe)
    if removed:
        logfire.warn("render: removed {count} unsafe item(s) from the answer", count=len(removed),
                     kinds=[r.get("kind") for r in removed], user=ctx.user, tenant=ctx.tenant)
    return message.model_copy(update={"content": safe, "additional_kwargs": {
        **message.additional_kwargs, "render": {"removed": removed}, "evidence": {"pii": pii}}})


def prompt_digest(ctx: SecurityContext) -> str:
    """The digest of the system prompt and the contacts it names, part of the semantic cache's namespace (a new prompt
    or a new manager misses old answers)."""
    return supervisor.prompt_digest(SYSTEM_PROMPT + contacts.known(ctx.tenant))[:16]


def cacheable(state) -> bool:
    """A conversation's first answer that used no tool, read nothing and is not itself from the cache."""
    messages = state["messages"]
    if len(messages) != 2 or not isinstance(messages[0], HumanMessage) or not isinstance(messages[1], AIMessage):
        return False
    last = messages[1]
    return (not last.tool_calls and not last.additional_kwargs.get("cache")
            and not last.additional_kwargs.get("no_cache") and not (state.get("taint") or {}).get("untrusted"))


# ------------------------------------------------------------------ 1. open_run

def open_run(state: State, runtime: Runtime[SecurityContext]):
    return {**supervisor.open_run(runtime.context, "react", state["messages"], SYSTEM_PROMPT), "approvals": None}


def after_open(state: State):
    return "close_run" if state["run"].get("status") in ("killed", "integrity") else "screen_input"


# ------------------------------------------------------------------ 2. screen_input

def screen_input(state: State):
    """Evidence only: PII counts in the person's message. Nothing here can block or change it."""
    asked = next((str(m.content) for m in reversed(state["messages"]) if isinstance(m, HumanMessage)), "")
    return {"evidence": {"input_pii": evidence.scan(asked)}}


# ------------------------------------------------------------------ 3. supervisor_gate (the hub)

def supervisor_gate(state: State, runtime: Runtime[SecurityContext]):
    stop = supervisor.check(runtime.context, state.get("run") or {})
    return {"run": stop} if stop else {}


def after_supervisor(state: State):
    return "close_run" if supervisor.stopped(state) else "planner"


# ------------------------------------------------------------------ 4. planner (the model call)

def cached_answer(ctx: SecurityContext, messages: list[BaseMessage]) -> AIMessage | None:
    """Semantic cache: only for a conversation's first message, before anything was called or read."""
    if len(messages) != 1 or not isinstance(messages[0], HumanMessage) or not cache.enabled():
        return None
    hit = cache.lookup(ctx, str(messages[0].content), prompt_digest(ctx))
    if hit is None:
        return None
    logfire.info("semantic cache hit ({similarity})", similarity=hit["similarity"], tenant=ctx.tenant, role=ctx.role)
    audit.record(ctx, "cache.hit", {"entry": hit["entry"], "similarity": hit["similarity"]},
                 thread_id=supervisor.thread_id())
    return AIMessage(content=hit["answer"], additional_kwargs={
        "cache": {"hit": True, "similarity": hit["similarity"], "entry": hit["entry"]}})


def offered_tools(ctx: SecurityContext) -> list[BaseTool]:
    """Only the tools OPA lists for this role; each tool checks again. One whose definition differs from the signed
    manifest is withheld from the model (F11)."""
    offered, withheld = integrity.trusted_tools([t for t in TOOLS if t.name in policy.tools_for(ctx.role)
                                                 and not tools.switched_off(t.name)])
    if withheld:
        audit.record(ctx, "integrity.tool_withheld", {"tools": withheld, "enforced": integrity.enforcing()},
                     thread_id=supervisor.thread_id())
    return offered


def ask_model(model: Runnable, prompt: str, messages: list[BaseMessage], names: list[str], span) -> AIMessage:
    """The model's reply. When the provider refuses it because the model called a tool that it was not offered, asks
    once more with the real tool names in the system prompt (that note is not kept in the conversation)."""
    try:
        return model.invoke([SystemMessage(prompt), *messages])
    except Exception as exc:
        bad_tool = tool_errors.invalid_tool_call(exc)
        if bad_tool is None:
            raise
    logfire.warn("model called a tool it does not have: {bad_tool}; asking again", bad_tool=bad_tool,
                 tools_offered=names)
    span.set_attribute("zta.invalid_tool_call", bad_tool)
    try:
        return model.invoke([SystemMessage(prompt + tool_errors.retry_note(bad_tool, names)), *messages])
    except Exception as exc:
        bad_again = tool_errors.invalid_tool_call(exc)
        if bad_again is None:
            raise
    logfire.error("model called a tool it does not have again: {bad_tool}; giving up", bad_tool=bad_again,
                  tools_offered=names)
    return AIMessage(content=tool_errors.give_up_answer(bad_again), additional_kwargs={"no_cache": True})


def plan_next_step(models: Models, state: State, ctx: SecurityContext) -> dict:
    messages = state["messages"]
    if (cached := cached_answer(ctx, messages)) is not None:
        return {"messages": [cached]}
    offered = offered_tools(ctx)
    names = [t.name for t in offered]
    # The whole conversation goes to the model, so everything it has read so far counts (ADR 0032).
    chosen, stop = models.for_text(ctx, labels.confidential(labels.data_read(messages)))
    if chosen is None:
        return {"run": stop}
    prompt = SYSTEM_PROMPT.format(
        tenant=ctx.tenant, user=ctx.user, name=ctx.display_name, role=ctx.role,
        tools=tool_errors.tool_list(names), contacts=contacts.known(ctx.tenant))
    messages_in = [SystemMessage(prompt), *messages]
    bound = chosen.model.bind_tools(offered)
    with observability.chat_span(ctx, "planner", chosen.name) as span:
        span.set_attribute("zta.tools_offered", names)
        response = ask_model(bound, prompt, messages, names, span)
        used = supervisor.usage(messages_in, response)
        observability.record_chat(span, messages_in, response, used, chosen.name)
    return {"messages": [response], "run": supervisor.charge_model_call(ctx, used)}


def after_planner(state: State):
    if supervisor.stopped(state):
        return "close_run"
    last = state["messages"][-1]
    return "authorize_tools" if isinstance(last, AIMessage) and last.tool_calls else "screen_output"


# ------------------------------------------------------------------ 5. authorize_tools

def verdict_for(ctx: SecurityContext, call: dict, context: dict, over: dict[str, str],
                withheld: dict[str, str]) -> policy.Decision:
    """What our own checks refuse (budget, a changed tool, one that is switched off), or else OPA's verdict."""
    if call["id"] in over:
        return policy.Decision("deny", "budget", f"Refused by the run's budget: {over[call['id']]}.")
    if call["name"] in withheld:
        return policy.Decision("deny", "tool_integrity", f"Refused: {withheld[call['name']]}.")
    if off := tools.switched_off(call["name"]):
        return policy.Decision("deny", "switched_off", off)
    return policy.decide(tenant=ctx.tenant, role=ctx.role, user=ctx.user, tool=call["name"], args=call["args"],
                         context=context)


def waits_for_approval(pending: dict[str, dict], answered: dict[str, str]) -> bool:
    return any(p["verdict"] == "approve" and call_id not in answered for call_id, p in pending.items())


def all_refused(pending: dict[str, dict]) -> bool:
    return all(p["verdict"] == "deny" for p in pending.values())


def authorize_tools(state: State, runtime: Runtime[SecurityContext]):
    """OPA's verdict for every tool call (with the taint labels) and the tool budget. No side effects
    but the audit rows: this node never re-runs on resume (approval_gate does)."""
    ctx = runtime.context
    messages = state["messages"]
    calls = messages[-1].tool_calls
    over = supervisor.tool_budget(state.get("run") or {}, calls)
    _, withheld = integrity.trusted_tools([t for t in TOOLS if t.name in {c["name"] for c in calls}])
    pending: dict[str, dict] = {}
    for call in calls:
        context = labels.context_for(ctx.tenant, call, messages)
        decision = verdict_for(ctx, call, context, over, withheld)
        pending[call["id"]] = {"verdict": decision.verdict, "rule": decision.rule, "reason": decision.reason,
                               "approvers": list(decision.approvers), "context": context}
        logfire.info("policy: {tool} for {user} ({role}) -> {verdict}", tool=call["name"], user=ctx.user,
                     role=ctx.role, tenant=ctx.tenant, verdict=decision.verdict, rule=decision.rule,
                     untrusted=context.get("untrusted"))
        audit.record(ctx, "tool.decision", {"call_id": call["id"], "tool": call["name"],
                                            "verdict": decision.verdict, "rule": decision.rule,
                                            "args": digest(repr(sorted(call["args"].items()))),
                                            "untrusted": bool(context.get("untrusted"))},
                     thread_id=supervisor.thread_id(), required=decision.verdict != "deny")
    update: dict = {"pending": pending, "run": supervisor.charge_tools(calls)}
    if waits_for_approval(pending, state.get("approvals") or {}):
        update["run"] |= {"paused_at": time.time()}
    elif all_refused(pending):
        # Nothing may run: the model is told why, and the loop goes back to the hub.
        names = {c["id"]: c["name"] for c in calls}
        update["messages"] = [ToolMessage(f"Refused by policy ({p['rule']}): {p['reason']}", tool_call_id=call_id,
                                          name=names[call_id], status="error") for call_id, p in pending.items()]
    return update


def after_authorize(state: State):
    pending = state.get("pending") or {}
    if waits_for_approval(pending, state.get("approvals") or {}):
        return "approval_gate"
    return "supervisor_gate" if all_refused(pending) else "execute_tools"


# ------------------------------------------------------------------ 6. approval_gate

def approval_gate(state: State, runtime: Runtime[SecurityContext]):
    """interrupt() for each approval stage. Runs again from the top on resume, so nothing before the
    interrupts may have a side effect; the audit row is written once every stage has answered."""
    ctx = runtime.context
    messages = state["messages"]
    answered = state.get("approvals") or {}
    pending = []
    for call in messages[-1].tool_calls:
        p = (state.get("pending") or {}).get(call["id"])
        if p and p["verdict"] == "approve" and call["id"] not in answered:
            decision = policy.Decision("approve", p["rule"], p["reason"], tuple(p["approvers"]))
            pending.append(action_for_card(ctx, call, decision, p["context"], messages))
    if not pending:
        return {}
    verdicts, log = approvals.ask(ctx, pending, labels.data_read(messages), state["run"]["id"])
    paused_at = (state.get("run") or {}).get("paused_at")
    waited = max(0.0, time.time() - paused_at) if paused_at else 0.0
    approvals.record_answers(ctx, log)
    return {"approvals": verdicts, "approval_log": log,
            "run": {"used": {"paused_seconds": round(waited, 3)}, "paused_at": None}}


# ------------------------------------------------------------------ 7. execute_tools

def enforce(request: ToolCallRequest, execute):
    """The last check, right before a tool runs: kill switch, budget, the same rules and labels, plus the
    recorded approval."""
    ctx: SecurityContext = request.runtime.context
    call = request.tool_call
    state = request.state

    def refuse(text: str) -> ToolMessage:
        return ToolMessage(text, tool_call_id=call["id"], name=call["name"], status="error")

    stop = killswitch.run_stop(ctx, supervisor.thread_id())
    if stop:
        return refuse(f"Not done: stopped by the kill switch (#{stop['id']}).")
    planned = (state.get("pending") or {}).get(call["id"]) or {}
    if planned.get("rule") in ("budget", "tool_integrity", "switched_off"):
        return refuse(planned["reason"])
    decision = decide(ctx, call, state["messages"])
    if why := approvals.why_not(decision, call["id"], state):
        return refuse(why)
    approved = tools.approved_call(call["id"]) if decision.verdict == "approve" else contextlib.nullcontext()
    with observability.execute_tool_span(ctx, call["name"], call["id"], call["args"]) as span, approved:
        result = execute(request)
        status = getattr(result, "status", "success")
        observability.record_tool_result(span, str(getattr(result, "content", "")), status)
    audit.record(ctx, "tool.result", {"call_id": call["id"], "tool": call["name"], "status": status,
                                      "result": digest(str(getattr(result, "content", "")))},
                 thread_id=supervisor.thread_id())
    return result


# ------------------------------------------------------------------ 8. label_results

def label_results(state: State, runtime: Runtime[SecurityContext]):
    """Fences article and ticket text as untrusted data before the model sees it, and raises the taint. It also
    charges what another agent's model used for these results: this is the first step that sees them all."""
    messages = state["messages"]
    last_ai = max(i for i, m in enumerate(messages) if isinstance(m, AIMessage))
    args_of = {c["id"]: c["args"] for c in messages[last_ai].tool_calls}
    results = messages[last_ai + 1:]
    fenced, sources = [], []
    update = supervisor.charge_other_agents(runtime.context, results)
    for m in results:
        if not (isinstance(m, ToolMessage) and m.status != "error" and m.name in labels.DATA_TOOLS):
            continue
        text = str(m.content)
        if text in labels.OWN_TEXT or labels.unfence(text) != text:
            continue
        args = args_of.get(m.tool_call_id, {})
        source = str(args.get("ticket_id") or args.get("query") or args.get("question") or "")[:80]
        fenced.append(m.model_copy(update={"content": labels.spotlight(m.name, source, text)}))
        sources += [i["id"] for i in labels.items_from_result(m.name, args, text, m.artifact)]
    if not fenced:
        return update
    if not (state.get("taint") or {}).get("untrusted"):
        audit.record(runtime.context, "taint.raised", {"sources": sorted(set(sources))[:50]},
                     thread_id=supervisor.thread_id())
    step = (state.get("run") or {}).get("used", {}).get("model_calls", 0)
    return update | {"messages": fenced, "taint": {"untrusted": True, "sources": sources, "raised_at": step}}


# ------------------------------------------------------------------ 9. screen_output

def screen_output(state: State):
    """Evidence only: PII counts in the model's answer, before it is rendered."""
    return {"evidence": {"output_pii": evidence.scan(str(state["messages"][-1].content))}}


# ------------------------------------------------------------------ 10. output_renderer

def output_renderer(state: State, runtime: Runtime[SecurityContext]):
    """The answer is made safe before anyone sees it (F7), and scanned for PII (evidence)."""
    ctx = runtime.context
    last = state["messages"][-1]
    if searches := web_sources(state["messages"]):   # a cited number that none of the listed pages has goes
        numbers = {page["n"] for search in searches for page in search["sources"]}
        last = last.model_copy(update={"content": cite_only(str(last.content), numbers)})
    answer = finish_answer(ctx, last)
    audit.record(ctx, "output.release", {"removed": len(answer.additional_kwargs["render"]["removed"]),
                                         "answer": digest(str(answer.content))}, thread_id=supervisor.thread_id())
    if cacheable(state):
        entry = cache.store(ctx, str(state["messages"][0].content), str(answer.content), prompt_digest(ctx))
        if entry:
            audit.record(ctx, "cache.store", {"entry": entry}, thread_id=supervisor.thread_id())
    return {"messages": [answer]}


# ------------------------------------------------------------------ 11. close_run

def close_run(state: State, runtime: Runtime[SecurityContext]):
    return supervisor.close_run(runtime.context, state.get("run") or {}, supervisor.final_answer(state["messages"]))


def build_graph(model: BaseChatModel | None = None, checkpointer=None):
    models = Models(model)

    def planner(state: State, runtime: Runtime[SecurityContext]):
        return plan_next_step(models, state, runtime.context)

    builder = StateGraph(State, context_schema=SecurityContext)
    builder.add_node("open_run", open_run)
    builder.add_node("screen_input", screen_input)
    builder.add_node("supervisor_gate", supervisor_gate)
    builder.add_node("planner", planner)
    builder.add_node("authorize_tools", authorize_tools)
    builder.add_node("approval_gate", approval_gate)
    # handle_tool_errors: a tool's own PolicyDenied or failure goes back to the model as a message
    builder.add_node("execute_tools", ToolNode(TOOLS, handle_tool_errors=True, wrap_tool_call=enforce))
    builder.add_node("label_results", label_results)
    builder.add_node("screen_output", screen_output)
    builder.add_node("output_renderer", output_renderer)
    builder.add_node("close_run", close_run)
    builder.add_edge(START, "open_run")
    builder.add_conditional_edges("open_run", after_open, ["screen_input", "close_run"])
    builder.add_edge("screen_input", "supervisor_gate")
    builder.add_conditional_edges("supervisor_gate", after_supervisor, ["planner", "close_run"])
    builder.add_conditional_edges("planner", after_planner, ["authorize_tools", "screen_output", "close_run"])
    builder.add_conditional_edges("authorize_tools", after_authorize,
                                  ["approval_gate", "execute_tools", "supervisor_gate"])
    builder.add_edge("approval_gate", "execute_tools")
    builder.add_edge("execute_tools", "label_results")
    builder.add_edge("label_results", "supervisor_gate")
    builder.add_edge("screen_output", "output_renderer")
    builder.add_edge("output_renderer", "close_run")
    builder.add_edge("close_run", END)
    return builder.compile(checkpointer=checkpointer if checkpointer is not None else InMemorySaver())


NODES = ("open_run", "screen_input", "supervisor_gate", "planner", "authorize_tools", "approval_gate",
         "execute_tools", "label_results", "screen_output", "output_renderer", "close_run")
