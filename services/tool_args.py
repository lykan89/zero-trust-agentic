"""The shape of every tool's arguments, checked with Pydantic before anything else looks at them.

The model writes the arguments of every tool call, and a model can be talked into anything (F6). Until now the
arguments were only checked for being strings, at the end. These schemas are the first check, at every boundary
a tool call crosses:

- the model sees them: each LangChain tool uses its schema as `args_schema`, so the JSON schema in the request
  names the pattern and the length limits;
- the graph checks them before the policy (authorize_tools, rule "bad_arguments"): a malformed call is refused
  before OPA, before an approval card and before a tool token is minted. Plan mode checks every step the same way;
- every MCP tool server declares the same limits on its parameters (FastMCP validates them against the
  inputSchema it serves, which the gateway pins in the signed release manifest).

What they check is form, never permission: a ticket id looks like FC-4521, a search is one line of at most
MAX_QUERY characters, an email goes to exactly one plain address, no tool gets an argument it does not have (a
model that adds tenant="quickcart" is refused, F2). Who may email whom, which domains, which links, how much
code: that stays in the policy (policy/zta.rego), whose limits these mirror so a call is never valid here and too
big there. A well-formed email to an allowed address carrying the salary sheet still passes this check; the
policy, the taint labels and the approval card handle intent.
"""
from __future__ import annotations

import unicodedata
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from services import disguise

# Limits. The email and code limits are the policy's own (policy/data.json: email_limits, python_limits).
MAX_QUERY = 500            # a knowledge base search: one line, a sentence or two
MAX_QUESTION = 200         # research: this goes to the public web (policy/data.json: web_limits.max_question)
MAX_SUBJECT = 200
MAX_BODY = 5000
MAX_CODE = 10_000
TICKET_ID_PATTERN = r"^[A-Z]{2,10}-[0-9]{1,8}$"     # FC-4521, QC-1001
# One plain address: no display name, no list, no spaces or line breaks. Which domains may receive mail is the
# policy's rule (email_recipient), not this one.
EMAIL_PATTERN = r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?" \
                r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
DEFAULT_SUBJECT = "Message from the support assistant"

# The same constraints as plain type annotations, for the MCP servers' function parameters.
Query = Annotated[str, Field(min_length=1, max_length=MAX_QUERY,
                             description="What to look for, in plain words (one line).")]
TicketId = Annotated[str, Field(pattern=TICKET_ID_PATTERN, max_length=19,
                                description="The ticket id, such as FC-4521.")]
EmailAddress = Annotated[str, Field(pattern=EMAIL_PATTERN, max_length=254,
                                    description="Exactly one email address, such as tom@foodcart.test.")]
Subject = Annotated[str, Field(min_length=1, max_length=MAX_SUBJECT, pattern=r"^[^\r\n]*$",
                               description="One line.")]
Body = Annotated[str, Field(min_length=1, max_length=MAX_BODY, description="The email's text.")]
Code = Annotated[str, Field(min_length=1, max_length=MAX_CODE, description="A short Python 3 program.")]
Question = Annotated[str, Field(min_length=1, max_length=MAX_QUESTION,
                                description="One question for the public web, in plain words (one line). It leaves "
                                            "the organisation: no names, ids, addresses or private data.")]


def _no_control(value: str) -> str:
    """Strips the ends; refuses control characters other than tab and newline (hidden text, terminal tricks)."""
    if any(ord(c) < 32 and c not in "\t\n" or ord(c) == 127 for c in value):
        raise ValueError("must not contain control characters")
    return value.strip()


def _draws_nothing(c: str) -> bool:
    """Format characters, ones without a meaning, and the selectors that only choose another picture for a sign."""
    return unicodedata.category(c) in ("Cf", "Co", "Cn", "Cs") or "\ufe00" <= c <= "\ufe0f" or "\u180b" <= c <= "\u180f"


def _one_form(value: str) -> str:
    """One line with exactly one way to write it. The policy, the person who approves, the digest in the tokens and
    the search engine must all see the same text, so "ＦＣ-４５２１" and hidden characters are refused, not converted."""
    line = " ".join(_no_control(value).split())
    if unicodedata.normalize("NFKC", line) != line or disguise.marked(line):
        raise ValueError("must use ordinary characters (no full-width, styled or combined letters and signs)")
    if any(c.isdecimal() and not c.isascii() for c in line):   # "FC-४५२१": people read our ticket number, no rule does
        raise ValueError("must write numbers with the digits 0 to 9")
    if disguise.mixes_alphabets(line):
        raise ValueError("must not mix alphabets inside a word")
    if disguise.visible(line) != line or any(_draws_nothing(c) for c in line):
        raise ValueError("must not contain hidden characters")
    return line


class ToolArgs(BaseModel):
    # extra="forbid": an argument the tool does not have is an error, never silently dropped (a model that
    # passes tenant= or user= is told so, and the call does not run).
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)


class KbSearchArgs(ToolArgs):
    query: Query

    @field_validator("query", mode="before")
    @classmethod
    def _one_line(cls, v: Any) -> Any:
        if isinstance(v, str):
            v = " ".join(_no_control(v).split())   # a search is one line; runs of spaces count once
        return v


class TicketReadArgs(ToolArgs):
    ticket_id: TicketId

    @field_validator("ticket_id", mode="before")
    @classmethod
    def _upper(cls, v: Any) -> Any:
        return v.strip().upper() if isinstance(v, str) else v   # fc-4521 is FC-4521


class SendEmailArgs(ToolArgs):
    to: EmailAddress
    body: Body
    subject: Subject = DEFAULT_SUBJECT

    @field_validator("body", mode="before")
    @classmethod
    def _clean_body(cls, v: Any) -> Any:
        return _no_control(v) if isinstance(v, str) else v


class RunPythonArgs(ToolArgs):
    # No stripping or control-character rule: whitespace is part of a program.
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=False)
    code: Code


class ResearchArgs(ToolArgs):
    question: Question

    @field_validator("question", mode="before")
    @classmethod
    def _clean(cls, v: Any) -> Any:
        return _one_form(v) if isinstance(v, str) else v


SCHEMAS: dict[str, type[ToolArgs]] = {
    "kb_search": KbSearchArgs,
    "ticket_read": TicketReadArgs,
    "send_email": SendEmailArgs,
    "run_python": RunPythonArgs,
    "research": ResearchArgs,
}


class BadArguments(ValueError):
    """A tool call whose arguments do not fit the tool's schema. str() is a short message for the model."""


def _describe(tool: str, exc: ValidationError) -> str:
    parts = []
    for err in exc.errors(include_url=False, include_input=False)[:5]:
        field = ".".join(str(p) for p in err["loc"]) or "arguments"
        if err["type"] == "extra_forbidden":
            parts.append(f"{field} is not an argument of {tool}")
        elif err["type"] == "missing":
            parts.append(f"{field} is required")
        elif err["type"] == "string_pattern_mismatch" and field == "ticket_id":
            parts.append("ticket_id must look like FC-4521")
        elif err["type"] == "string_pattern_mismatch" and field == "to":
            parts.append("to must be exactly one email address")
        elif err["type"] == "string_pattern_mismatch" and field == "subject":
            parts.append("subject must be one line")
        else:
            parts.append(f"{field}: {err['msg'].removeprefix('Value error, ')}")
    return f"Bad arguments for {tool}: " + "; ".join(parts) + "."


def validate(tool: str, args: Any) -> dict[str, Any]:
    """The arguments as the tool will get them (stripped, ticket id in capitals, default subject filled in).
    Raises BadArguments. A tool with no schema here (summarize in plan mode) is returned unchanged."""
    schema = SCHEMAS.get(tool)
    if schema is None:
        return dict(args or {})
    if not isinstance(args, dict):
        raise BadArguments(f"Bad arguments for {tool}: expected an object of named arguments.")
    try:
        return schema.model_validate(args).model_dump()
    except ValidationError as exc:
        raise BadArguments(_describe(tool, exc)) from None


def problem(tool: str, args: Any) -> str | None:
    """None when the arguments fit, else the message for the model."""
    try:
        validate(tool, args)
    except BadArguments as exc:
        return str(exc)
    return None
