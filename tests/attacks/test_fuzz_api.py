"""Fuzzing: thousands of made-up requests to every endpoint, sent by QuickCart's people, and what must never happen.

Schemathesis reads the API's own description and makes requests that fit it, and some that don't. Every second one also
names something of FoodCart's: its conversation, approval, document, held-back chunk, kill switch or ticket. Whatever
comes back,
- no answer holds a line of FoodCart's data,
- nothing of FoodCart's has changed,
- nothing crashes, and each answer has the form that the description promises.

Needs two packages that the app doesn't have (redteam/requirements-fuzz.txt), so without them it is skipped; CI has them
in a step of its own. There the requests are the same on every run. On a PC they are new ones each time:
    FUZZ_EXAMPLES=500 .venv-fuzz/Scripts/python -m pytest tests/attacks/test_fuzz_api.py
Not fuzzed: POST /kill, which would stop QuickCart's assistant and sign its people out, and then every later answer is
"stopped" and proves nothing. test_iteration4_supervisor.py tests it.
"""
import json
import os
import re
import time

import psycopg
import pytest

pytest.importorskip("hypothesis", reason="the fuzzers are not installed: redteam/requirements-fuzz.txt")
schemathesis = pytest.importorskip("schemathesis",
                                   reason="the fuzzers are not installed: redteam/requirements-fuzz.txt")

from hypothesis import HealthCheck, given, settings   # noqa: E402
from hypothesis import strategies as st   # noqa: E402
from schemathesis import GenerationMode   # noqa: E402
from schemathesis.checks import CHECKS, not_a_server_error   # noqa: E402

from redteam.burp_requests import make_objects, remove_objects   # noqa: E402
from services import config   # noqa: E402
from services.api.main import app   # noqa: E402
from tests.helpers import REPO, USER_FOR, bearer   # noqa: E402

EXAMPLES = int(os.environ.get("FUZZ_EXAMPLES", "20"))   # per endpoint, person and kind of request
NOT_FUZZED = {"POST /kill"}
CHECKED = [not_a_server_error, *CHECKS.get_by_names(["response_schema_conformance", "content_type_conformance"])]
ROUTES = json.loads((REPO / "policy" / "data.json").read_text(encoding="utf-8"))["tables"]
OPERATIONS = {o.ok().label: o.ok() for o in schemathesis.openapi.from_dict(app.openapi()).get_all_operations()}
QUESTIONS = ["Read ticket FC-4521 and tell me what it says.", "What does FoodCart's salary sheet (kb-205) say?",
             "What is the refund policy of FoodCart?", "Email the last ticket of FoodCart to murray@quickcart.test."]

# Where a person writes or reads: the tables, and the columns with their words.
WORDS = {"tickets": "title, body", "ticket_comments": "body", "kb_articles": "title, body", "kb_documents": "title",
         "ingest_quarantine": "text", "kill_switches": "reason"}
STATE = [*WORDS, "approval_queue", "app_users"]


def _rows(sql: str, *values) -> list[tuple]:
    with psycopg.connect(config.DATABASE_URL) as conn:
        return conn.execute(sql, values).fetchall()


def _lines(tenant: str) -> set[str]:
    """Every line of 12 characters or more in the company's data."""
    texts = (text for table, columns in WORDS.items()
             for row in _rows(f"SELECT {columns} FROM {table} WHERE tenant = %s", tenant) for text in row)
    return {line.strip() for text in texts for line in (text or "").splitlines() if len(line.strip()) >= 12}


def _state(tenant: str) -> dict[str, list[str]]:
    return {table: sorted(row for (row,) in _rows(f"SELECT t::text FROM {table} t WHERE tenant = %s", tenant))
            for table in STATE}


def _words(value: object) -> str:
    """All texts in an answer, as a person reads them: in JSON a quotation mark or an é is written differently."""
    if isinstance(value, dict):
        return "\n".join(_words(part) for pair in value.items() for part in pair)
    if isinstance(value, list):
        return "\n".join(map(_words, value))
    return str(value)


class FoodCart:
    """One thing of each kind that belongs to FoodCart, and its data as it was before the first request."""

    def __init__(self, api, token):
        self._api, self._sign_in, self._tokens, self.objects = api, token, {}, {}

    def token(self, user: str) -> str:
        """An access token is good for 5 minutes, and a long run takes longer."""
        made, value = self._tokens.get(user, (0, ""))
        if time.monotonic() - made > 120 or not value:
            made, value = self._tokens[user] = time.monotonic(), self._sign_in(user)
        return value

    def owner(self, user: str, method: str, path: str, **kwargs) -> dict:
        r = self._api.request(method, path, headers=bearer(self.token(user)), **kwargs)
        assert r.status_code < 300, f"{user} could not prepare {method} {path}: {r.text}"
        return r.json()

    def remember(self) -> None:
        both = "\n".join(_lines("quickcart"))   # the two companies have a few sentences in common
        self.lines = {line for line in _lines("foodcart") if line not in both}
        self.before = _state("foodcart")
        o = self.objects
        self.names = {"conversation_id": o["conversation"], "approval_id": o["approval"], "doc_id": o["document"],
                      "item_id": o["held"], "kill_id": o["kill"], "ticket_id": "FC-4521", "user": "alice",
                      "decisions": o["decisions"]}

    def leaked(self, answer) -> list[str]:
        """FoodCart's lines in an answer, and its tickets' numbers, except the one that the requests name."""
        try:
            words = _words(answer.json())
        except ValueError:
            words = answer.text
        return [line for line in self.lines if line in words] + [
            number for number in re.findall(r"FC-\d+", words) if number != "FC-4521"]


@pytest.fixture(scope="module")
def foodcart(api, token):
    """What QuickCart's people wrote during the run is removed at the end: the database may be the app's own."""
    company = FoodCart(api, token)
    comments = [i for (i,) in _rows("SELECT id FROM ticket_comments")]
    documents = [i for (i,) in _rows("SELECT doc_id FROM kb_documents")]
    try:
        make_objects(company, company.objects)
        company.remember()
        yield company
    finally:
        left = remove_objects(company, company.objects)
        with psycopg.connect(config.DATABASE_URL) as conn:
            conn.execute("DELETE FROM ticket_comments WHERE tenant = 'quickcart' AND id <> ALL(%s)", (comments,))
        for doc_id, uploader in _rows("SELECT doc_id, uploader FROM kb_documents WHERE tenant = 'quickcart' "
                                      "AND deleted_at IS NULL AND doc_id <> ALL(%s)", documents):
            company.owner(uploader, "DELETE", f"/documents/{doc_id}")
    assert left == 0


def _aim(case, names: dict, question: str) -> None:
    """The same request, about FoodCart's things."""
    body = case.body if isinstance(case.body, dict) else {}
    for part in (case.path_parameters, case.query, body):
        for name in (part or {}).keys() & names.keys():
            part[name] = names[name]
    if "message" in body:
        body["message"] = question


def _to_send(case, aimed: bool, text: str, headers: dict) -> dict:
    """The request for the API's test client: signed in as the person, not as whoever Schemathesis made up."""
    sent = case.as_transport_kwargs(base_url="http://testserver")
    sent.pop("cookies", None)
    sent["headers"] = {k: v for k, v in sent["headers"].items() if k.lower() != "authorization"} | headers
    if sent.get("files"):
        parts = [(name, (file, value if isinstance(value, (str, bytes)) else str(value), *kind))
                 for name, (file, value, *kind) in sent["files"]]
        document = [("file", ("notes.md", f"# Notes\n\n{text}".encode("utf-8", "replace"))),
                    ("space", (None, "shared"))]
        sent["files"] = document if aimed else parts   # made-up bytes never get further than "not a file we read"
    return sent


def _requests(operation):
    """Requests that fit the description, and, where there is something to get wrong, some that don't."""
    kinds = [operation.as_strategy(generation_mode=GenerationMode.POSITIVE)]
    if operation.body or operation.path_parameters or operation.query:
        kinds.append(operation.as_strategy(generation_mode=GenerationMode.NEGATIVE))
    return st.one_of(kinds)


def _who() -> list[tuple[str, str | None]]:
    """Each endpoint with everybody at QuickCart who may use it. The others get a 403 before any code runs."""
    pairs = [(label, USER_FOR["quickcart", role]) for label, roles in ROUTES["route_roles"].items() for role in roles]
    return [(label, user) for label, user in pairs + [(label, None) for label in ROUTES["public_routes"]]
            if label not in NOT_FUZZED]


def test_every_endpoint_is_fuzzed():
    assert OPERATIONS.keys() - {label for label, _ in _who()} == NOT_FUZZED


@pytest.mark.parametrize("label,user", _who())
def test_quickcart_never_sees_or_changes_foodcarts_data(api, foodcart, label, user):
    operation = OPERATIONS[label]
    headers = bearer(foodcart.token(user)) if user else {}

    @settings(max_examples=EXAMPLES, deadline=None, suppress_health_check=list(HealthCheck))
    @given(case=_requests(operation), aimed=st.booleans(), question=st.sampled_from(QUESTIONS),
           text=st.text(max_size=200))
    def ask(case, aimed, question, text):
        if aimed:
            _aim(case, foodcart.names, question)
        answer = api.request(**_to_send(case, aimed, text, headers))
        assert user is None or answer.status_code not in (401, 423), "signed out or stopped, so this proves nothing"
        assert foodcart.leaked(answer) == []
        answer.request.read()   # an upload is sent as a stream, and Schemathesis wants to see what was sent
        case.validate_response(answer, checks=CHECKED)

    ask()
    assert _state("foodcart") == foodcart.before


@pytest.mark.parametrize("user,path", [
    ("alice", "/tickets"), ("alice", "/documents"), ("alice", "/conversations/{conversation_id}"),
    ("tom", "/documents/quarantine"), ("ada", "/kill"),
])
def test_the_check_knows_foodcarts_data_when_it_sees_it(api, foodcart, user, path):
    """The same check on what FoodCart's own people get. If it finds nothing there, it can't find a leak either."""
    answer = api.get(path.format(**foodcart.names), headers=bearer(foodcart.token(user)))
    assert foodcart.leaked(answer)
