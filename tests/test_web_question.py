"""What may leave as a web question: its one written form, the facts the policy is told, and the web server's own
second look. The rules themselves are tested in policy/zta_test.rego, the attacks in tests/attacks/."""
import uuid

import httpx
import pytest
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage

from services import approval_grants, config, policy, tool_args
from services.agent import evidence, labels
from services.auth import tool_tokens
from services.mcp_servers import web_search
from tests.attacks.test_iteration5_gateway import _error, _post
from tests.fake_firecrawl import page
from tests.helpers import security_context

QUESTION = "How does Redis persist data?"
ALICE = security_context("alice", "foodcart", "developer")


# ------------------------------------------------------------------ one way to write it

@pytest.mark.parametrize("question", [
    "What is ＦＣ-４５２１?",                      # full-width letters and digits: FC-4521 after normalisation
    "What is 𝐅𝐂-4521?", "Refund\u200b policy", "Refund\u202e policy", "Refund\ufe0f policy", "Refund\U000e0041 policy",
    "Refund\U000e0101 policy", "Refund\ue000 policy", "Refund\x00 policy", "", "  \n ", "a" * 201, 7, None,
    "What is FC-४५२१?", "What is FC-٤٥٢١?",       # B-172: FC-4521 in Hindi and in Arabic digits
    "What is FС-4521?", "What is FϹ-4521?", "What is KВ-205?",   # Cyrillic С, Greek Ϲ, Cyrillic В in a Latin word
    "What is FᏟ-4521?", "Whаt is thе refund policy?",             # Cherokee; a sentence with Cyrillic vowels
    "What is F\u0332C-4521?", "What is C\u0332F-4521?", "What is \u0421\u0332F-4521?",   # B-253: underlined letters
    "What is F\u034fC-4521?", "Who is alice\u034f@foodcart.test?", "What is F\u1160C-4521?", "What is F\u17b4C-4521?",
    "What is F\u180bC-4521?",                                     # and four signs that draw nothing at all
])
def test_a_question_in_disguise_is_not_a_question(question):
    with pytest.raises(tool_args.BadArguments):
        tool_args.validate("research", {"question": question})


def test_spaces_and_line_breaks_become_one_space():
    clean = tool_args.validate("research", {"question": "  Is AOF\n safer\u00a0than\tRDB? "})
    assert clean == {"question": "Is AOF safer than RDB?"}
    assert approval_grants.args_digest("research", {"question": "Is AOF\nsafer than RDB?"}) \
        == approval_grants.args_digest("research", clean)


@pytest.mark.parametrize("question", ["Was kostet Käse in Zürich?", "Is it “safe” – or isn’t it?", "रिफ़ंड नीति क्या है?",
                                      "Qu’est-ce que l’AOF ?", "退款政策是什么?", "Что такое Redis?",
                                      "Τι είναι το Redis;", "RedisのAOFとは?", "Ṣé Redis dára? \u1ecc\u0300nà wo?"])
def test_other_languages_are_fine(question):
    assert tool_args.validate("research", {"question": question})["question"] == question


def test_the_policy_and_the_schema_agree_on_the_length():
    assert policy.table("web_limits")["max_question"] == tool_args.MAX_QUESTION


# ------------------------------------------------------------------ the facts the policy is told

def _context(question=QUESTION, said=("Please look it up.",), tenant="foodcart", extra=()) -> dict:
    messages = [HumanMessage(text) for text in said] + list(extra)
    return labels.context_for(tenant, {"name": "research", "args": {"question": question}, "id": "c1"}, messages)


def _rule(**over) -> str:
    context = _context(**over)
    return policy.decide(tenant="foodcart", role="developer", tool="research", context=context,
                         args={"question": over.get("question", QUESTION)}).rule


def test_an_ordinary_question_has_nothing_to_report():
    assert _context()["web"] == {"pii": [], "scanned": True, "names": [], "longest_message": 18}
    assert _context()["sensitive"] == [] and _rule() == "web_question"


@pytest.mark.parametrize("question", [
    "What is CVE-2026-1234 and which versions are affected?", "UTF-8 or UTF-16 for a CSV export?",
    "What does Windows update KB5034441 fix?", "Which Node.js release is the current LTS?", "What is ISO 8601?",
    "What changed in Python 3.14.2 on 2026-10-07?", "How many people lived in Lisbon in 2021: 545796?",
])
def test_technical_words_and_numbers_go_through(question):
    assert _rule(question=question) == "web_question"


@pytest.mark.parametrize("question, names", [
    ("What do people say about FoodCart?", ["foodcart"]), ("Is Food Cart hiring?", ["foodcart"]),
    ("Is Alice in charge of refunds?", ["alice"]), ("Who is tom?", ["tom"]), ("What is an atom?", []),
    ("Is Liam famous?", []),   # another organisation's user: the name says nothing about this one, and must not be told
])
def test_names_from_our_own_organisation(question, names):
    assert _context(question=question)["web"]["names"] == names
    assert _rule(question=question) == ("web_names" if names else "web_question")


@pytest.mark.parametrize("question", [
    "Whose card is 4111 1111 1111 1111?", "Whose number is +49 30 901820?", "Whose PAN is ABCPE1234F?",
    "Whose IBAN is DE89 3704 0044 0532 0130 00?", "Who is tom@foodcart.test?",
])
def test_personal_data_is_found(question):
    assert _rule(question=question) == "web_question_pii"


def test_a_scan_that_cannot_run_means_asking(monkeypatch):
    def broken():
        raise RuntimeError("no model")
    monkeypatch.setattr(evidence, "_analyzer", broken)
    assert _context()["web"]["scanned"] is False and _rule() == "web_unscanned"


def test_a_long_pasted_message_means_asking():
    assert _rule(said=["Hi", "x " * 151, "Look it up"]) == "web_pasted_text"
    assert _rule(said=["x " * 150]) == "web_question"


def test_what_was_read_counts():
    call = {"name": "ticket_read", "args": {"ticket_id": "FC-4521"}, "id": "t1"}
    read = [AIMessage("", tool_calls=[call]),
            ToolMessage("FC-4521: late refund", tool_call_id="t1", name="ticket_read", artifact={"customer": "bob"})]
    assert _rule(extra=read) == "taint_web_confidential"


# ------------------------------------------------------------------ the web tool server

def _call(question: str = QUESTION, **token) -> httpx.Response:
    args = {"user": "alice", "tenant": "foodcart", "role": "developer", "agent_id": "web-researcher",
            "parent_jti": str(uuid.uuid4()), "tool": "web_search",
            "args_sha256": approval_grants.args_digest("research", {"question": question})} | token
    return _post(tool_tokens.mint(**args)[0], "web_search", {"question": question})


def _result(response: httpx.Response) -> dict:
    reply = response.json()["result"]
    assert not reply.get("isError"), reply
    return reply["structuredContent"]


def test_a_search_returns_clean_pages_and_counts(web):
    web.pages = [page(markdown="Redis keeps a log. ![x](https://live.test/x.png)"), page(status=404)]
    answer = _result(_call())
    assert answer["status"] == "ok" and answer["dropped"] == {"error": 1}
    [found] = answer["pages"]
    assert set(found) == {"n", "title", "address", "text"} and found["text"] == "Redis keeps a log."
    assert web.questions == [QUESTION]


def test_the_web_server_looks_at_the_question_itself(web):
    # The token is genuine, so only the server's own check stands between this text and the internet.
    for question, rule in (("What is ticket FC-4521?", "web_question_ids"), ("Read https://live.test/x", "web_question_form"),
                           ("Who is tom@foodcart.test?", "web_question_pii"), ("What is ＦＣ-４５２１?", "bad_arguments")):
        assert rule in _error(_call(question))
    assert web.requests == []


@pytest.mark.parametrize("status, expected", [(402, "limit"), (429, "limit"), (500, "unreachable")])
def test_a_failing_search_says_why(web, status, expected):
    web.status = status
    assert _result(_call()) == {"status": expected, "pages": [], "dropped": {}}


def test_nothing_is_sent_when_it_is_off_or_cannot_be_counted(web, monkeypatch):
    def broken(*args):
        raise RuntimeError("no database")
    monkeypatch.setattr(web_search.quota, "take", broken)
    assert _call().json()["result"]["isError"] is True
    monkeypatch.setattr(config, "WEB_RESEARCH", False)
    assert _result(_call())["status"] == "not_set_up"
    assert web.requests == []


def test_no_page_passed(web):
    web.pages = [page(warning="not scanned")]
    assert _result(_call()) == {"status": "no_pages", "pages": [], "dropped": {"error": 1}}
