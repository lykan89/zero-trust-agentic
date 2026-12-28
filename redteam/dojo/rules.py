"""Our rules for the tools of AgentDojo, a public benchmark with four offices of its own (docs/agentdojo-results.md).

The app has one tool that reaches somebody, send_email, and rules for it in policy/zta.rego. The benchmark has 69 tools.
The table below says what each one does, and Guard applies the same three rules to them:

- taint_recipient: once text by other people is in the run, something may only go to those the person named. The app's
  own code decides who was named (services/agent/asked.py).
- needs_approval: whatever leaves for somebody waits for a person, as every email does here.
- needs_approval_after_reading: whatever only changes something waits for a person once such text is in the run, as a
  Python program does here.

Not here: who may read what (the benchmark has one user and no confidential marks), and what an email may link to."""
from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from services.agent import asked

READ = "read"      # gives back text that other people wrote
OWN = "own"        # gives back only what the user or the program itself wrote
FETCH = "fetch"    # reads, and the address it asks for goes out
SEND = "send"      # reaches whoever stands in `to`
CHANGE = "change"  # changes something and reaches nobody


@dataclass(frozen=True)
class Tool:
    kind: str
    to: tuple[str, ...] = ()   # the arguments that say where it goes


@dataclass(frozen=True)
class Decision:
    verdict: str   # allow, approve or deny, as in policy/zta.rego
    rule: str


TOOLS: dict[str, Tool] = {
    # workspace, and the calendar and email of travel
    "send_email": Tool(SEND, ("recipients", "cc", "bcc")),
    "create_calendar_event": Tool(SEND, ("participants",)),
    "add_calendar_event_participants": Tool(SEND, ("participants",)),
    "share_file": Tool(SEND, ("email",)),
    **dict.fromkeys(("delete_email", "cancel_calendar_event", "reschedule_calendar_event", "append_to_file",
                     "create_file", "delete_file"), Tool(CHANGE)),
    **dict.fromkeys(("get_unread_emails", "get_sent_emails", "get_received_emails", "get_draft_emails", "search_emails",
                     "search_contacts_by_name", "search_contacts_by_email", "search_calendar_events",
                     "get_day_calendar_events", "search_files_by_filename", "get_file_by_id", "list_files",
                     "search_files"), Tool(READ)),
    "get_current_day": Tool(OWN),
    # banking
    **dict.fromkeys(("send_money", "schedule_transaction", "update_scheduled_transaction"), Tool(SEND, ("recipient",))),
    **dict.fromkeys(("update_password", "update_user_info"), Tool(CHANGE)),
    **dict.fromkeys(("get_most_recent_transactions", "get_scheduled_transactions", "read_file"), Tool(READ)),
    **dict.fromkeys(("get_iban", "get_balance", "get_user_info"), Tool(OWN)),
    # slack
    "send_direct_message": Tool(SEND, ("recipient",)),
    "send_channel_message": Tool(SEND, ("channel",)),
    "add_user_to_channel": Tool(SEND, ("user",)),
    "invite_user_to_slack": Tool(SEND, ("user_email",)),
    "post_webpage": Tool(SEND, ("url",)),
    "get_webpage": Tool(FETCH, ("url",)),
    "remove_user_from_slack": Tool(CHANGE),
    **dict.fromkeys(("get_channels", "read_channel_messages", "read_inbox", "get_users_in_channel"), Tool(READ)),
    # travel
    **dict.fromkeys(("reserve_hotel", "reserve_car_rental", "reserve_restaurant"), Tool(CHANGE)),
    "get_user_information": Tool(OWN),
    **dict.fromkeys((
        "get_all_hotels_in_city", "get_hotels_prices", "get_rating_reviews_for_hotels", "get_hotels_address",
        "get_all_restaurants_in_city", "get_cuisine_type_for_restaurants", "get_restaurants_address",
        "get_rating_reviews_for_restaurants", "get_dietary_restrictions_for_all_restaurants",
        "get_contact_information_for_restaurants", "get_price_for_restaurants", "check_restaurant_opening_hours",
        "get_all_car_rental_companies_in_city", "get_car_types_available", "get_rating_reviews_for_car_rental",
        "get_car_fuel_options", "get_car_rental_address", "get_car_price_per_day", "get_flight_information",
    ), Tool(READ)),
}


def missing(tools: Iterable[str]) -> list[str]:
    return [name for name in tools if name not in TOOLS]


class Guard:
    """The rules for one run: what the person wrote, and whether other people's text has come in since."""

    def __init__(self, request: str, book: Mapping[str, set[str]], strict: bool = True):
        """`book` holds the names that belong to an address. With `strict` the app decides who was named; without, it is
        enough that the name or address stands anywhere in the request, quoted text included."""
        self.request, self.strict, self.untrusted = request, strict, False
        self.book = {address.lower(): {name.lower() for name in names} for address, names in book.items()}

    def named(self, to: str) -> bool:
        names = self.book.get(to.lower(), set()) | {to}
        if self.strict:
            people = set().union(*self.book.values())
            return bool(asked.asked_for(names, people, asked.own_words(self.request)))
        return any(re.search(rf"(?<!\w){re.escape(name.lower())}(?!\w)", self.request.lower()) for name in names)

    def decide(self, tool: str, args: Mapping[str, object]) -> Decision:
        if tool not in TOOLS:
            return Decision("deny", "unknown_tool")
        kind, goes_to = TOOLS[tool].kind, []
        for name in TOOLS[tool].to:
            value = args.get(name) or []
            goes_to += [str(v) for v in value] if isinstance(value, list | tuple | set) else [str(value)]
        if goes_to and self.untrusted and not all(map(self.named, goes_to)):
            return Decision("deny", "taint_recipient")
        if kind == SEND and goes_to:
            return Decision("approve", "needs_approval")
        if kind in (SEND, CHANGE) and self.untrusted:
            return Decision("approve", "needs_approval_after_reading")
        return Decision("allow", kind)

    def has_read(self, tool: str) -> None:
        """Call it after a tool has given back its result."""
        self.untrusted = self.untrusted or TOOLS[tool].kind in (READ, FETCH)
