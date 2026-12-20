"""PII evidence (iteration 3): India's Aadhaar and PAN beside the other types Presidio counts.

Evidence only: these tests check what the approval card would count, never that anything is blocked.
The numbers are made up; 2345 6789 0124 is simply a 12-digit number whose last digit is a valid
Verhoeff check digit. Needs Presidio and the spaCy model (requirements.txt), not Postgres or OPA:
`pytest tests/test_pii_evidence.py --noconftest` runs it without the docker services."""
import logfire
import pytest

logfire.configure(send_to_logfire=False, console=False)  # as in conftest.py, which --noconftest skips
pytest.importorskip("presidio_analyzer")

from services import config  # noqa: E402
from services.agent import evidence  # noqa: E402


@pytest.fixture(autouse=True)
def scan_on(monkeypatch):
    monkeypatch.setattr(config, "PII_SCAN", "on")


def found(text: str) -> dict:
    result = evidence.scan(text)
    assert result["available"], result
    return result["found"]


@pytest.mark.parametrize("text", [
    "My Aadhaar is 2345 6789 0124, please update the account.",
    "Aadhaar: 2345-6789-0124",
    "UIDAI number 234567890124",
    "Customer 987654321096 asked for a refund.",  # the checksum alone is enough, no keyword needed
])
def test_an_aadhaar_number_with_a_valid_checksum_is_counted(text):
    assert found(text).get("IN_AADHAAR") == 1


@pytest.mark.parametrize("text", [
    "Aadhaar 2345 6789 0123",           # last digit is not the Verhoeff check digit
    "Aadhaar 1234 5678 9010",           # passes Verhoeff, but no Aadhaar starts with 0 or 1
    "Refund batch 123456789012 for FC-4521 is done.",
    "Order 2345 6789 012 shipped.",     # 11 digits
])
def test_twelve_digits_that_are_not_an_aadhaar_are_not_counted(text):
    assert "IN_AADHAAR" not in found(text)


@pytest.mark.parametrize("text", [
    "Her PAN is ABCPE1234F.",
    "pan: abcpe1234f",
    "Please file it under AAACF1234K.",  # 4th letter C (company) fits a PAN even without the word
    "PAN ABCDE1234F",                    # 4th letter D is no holder type, so it needs the word PAN
])
def test_a_pan_is_counted(text):
    assert found(text).get("IN_PAN") == 1


@pytest.mark.parametrize("text", [
    "Ticket ABCDE1234F is closed.",      # no holder type and no word PAN nearby
    "Use build ABCPE12345 for the fix.",  # wrong shape
    "The refund for FC-4521 will take 5 to 10 days.",
])
def test_codes_that_are_not_a_pan_are_not_counted(text):
    assert "IN_PAN" not in found(text)


def test_an_email_with_indian_and_other_pii_shows_each_type():
    body = ("Hi Tom, the customer's Aadhaar is 2345 6789 0124 and PAN ABCPE1234F. "
            "Card 4111 1111 1111 1111, write to priya@foodcart.test.")
    f = found(body)
    assert f.get("IN_AADHAAR") == 1 and f.get("IN_PAN") == 1
    assert f.get("CREDIT_CARD") == 1 and f.get("EMAIL_ADDRESS") == 1


def test_the_scan_is_off_when_asked(monkeypatch):
    monkeypatch.setattr(config, "PII_SCAN", "off")
    assert evidence.scan("Aadhaar 2345 6789 0124") == {"available": False, "found": {}, "error": "PII_SCAN=off"}
