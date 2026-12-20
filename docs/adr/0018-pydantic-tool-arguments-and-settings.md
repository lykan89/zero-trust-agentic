# ADR 0018: Pydantic checks the shape of every tool call's arguments and every setting

Status: accepted (2026-12-18, smaller backlog; working doc issues 2 and 3)

## Context

The model writes every tool call's arguments, and a model can be talked into anything (F6). Arguments were only
checked for being strings: `ticket_read(ticket_id="QC-1001", tenant="quickcart")` reached the tool server (the
extra argument was dropped silently), and a malformed email address reached OPA and the approval card.
Settings were plain strings from `.env`: `KB_MIN_SIMILARITY=0,55` or `AGENT_MODE=plna` showed up mid-request, or
never (react ran instead of plan without a word).

## Decision

- `services/tool_args.py`: one Pydantic model per model tool, `extra="forbid"`, `strict=True`. Ticket ids look like
  `FC-4521` (lower case is accepted and upper-cased); a search is one line of at most 500 characters with no
  control characters; an email goes to exactly one plain address, with a one-line subject; sizes mirror the
  policy's own limits (email 200/5000, code 10000), checked by a test so they never drift apart.
- Enforced at every boundary a tool call crosses:
  - the model sees the constraints (each LangChain tool's `args_schema`; the injected run context is declared
    there too, so LangChain's own validation passes and the model can never set it);
  - `policy.decide()` refuses a call OPA would allow or send for approval with rule `bad_arguments`, so the react
    graph (authorize and execute), plan mode (each step, then the tool gets the normalised arguments) and the
    email server's own policy check all apply it; OPA's own refusal comes first, so a role is never told the
    argument rules of a tool it may not use;
  - each MCP server declares the same constraints on its parameters (`Annotated` types), so a caller with a valid
    tool token but malformed arguments is refused by the server itself.
- `services/config.py`: a pydantic-settings `Settings` class. Typed fields with allowed values and ranges, URLs
  checked for scheme and host, `OPENAI_EXTRA_BODY` must be a JSON object, settings that need each other are
  checked together (`MODEL_PROVIDER=openai` needs `OPENAI_MODEL` and `OPENAI_API_KEY`; an `EMBEDDING_MODEL_PATH`
  must be a folder). Any bad value raises `BadSettings`, which names every bad setting at once, when the module
  is imported: the API, UI, gateway and every command refuse to start. Empty still means the default
  (`OPENAI_TEMPERATURE` excepted: empty = not sent). Every field stays a module attribute (`config.SMTP_PORT`).
  `python -m services.config` checks the settings and prints them with secrets hidden.

## Why

The rule sits on the tool, so it holds whatever the model says and whoever hijacks it. Validation at every
boundary is the zero-trust rule for inputs, and the model is an input. pydantic-settings is the same library as
the schemas, so the same rules and error messages.

## Consequences

- Form is not intent: a well-formed email to an allowed colleague carrying the salary sheet still passes. Policy,
  taint labels and approval (ADRs 0004, 0005) handle intent.
- Any change to a schema changes the tool definitions the model and the gateway see, so the release manifest
  must be re-signed (`python -m services.integrity sign`, ADR 0013). Done on 2026-12-18 with key 06226ad312cbcd11.
- A provider that rejects `pattern` or `maxLength` in tool schemas would need them removed from what is sent;
  none of the OpenAI-compatible providers used here (DeepSeek, Groq) does.

## Where

services/tool_args.py, services/agent/tools.py, services/policy.py (decide), services/agent/plan.py,
services/mcp_servers/*.py, services/config.py; tests/attacks/test_tool_arguments.py, tests/test_settings.py.
