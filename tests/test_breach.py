"""Tests of the leak check: what leaves the computer, and what comes back.

The leak service is replaced by fake functions, so no test touches the
network. The HTTP function is checked with an ``httpx.MockTransport``.
"""

import functools
import hashlib
import json
import re
import uuid

import httpx
import pytest

from my_secure_passwords.core import breach
from my_secure_passwords.core.structures import STRUCTURES, field_keys
from my_secure_passwords.models.entities import Credential

CATEGORY = uuid.UUID("6f1c2a3e-0d4b-4c1a-9e7f-2b3c4d5e6f70")
ICON = "key-round"
PREFIX = re.compile(r"^[0-9A-F]{5}$")


def digest(password: str) -> str:
    """Return the upper case SHA-1 the service uses to name passwords."""
    return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()


def credential(password: str, name: str = "Site", **values) -> Credential:
    """Return a decrypted credential of the web login structure."""
    fields = {
        "id": uuid.uuid4(),
        "category_id": CATEGORY,
        "name": name,
        "icon": ICON,
        "username": "ana",
        "password": password,
    }
    fields.update(values)
    return Credential(**fields)


def answer(*passwords_and_counts: tuple[str, int]) -> dict[str, dict]:
    """Return the service answers (prefix -> suffix -> count) for passwords."""
    result: dict[str, dict[str, int]] = {}
    for password, count in passwords_and_counts:
        value = digest(password)
        result.setdefault(value[:5], {})[value[5:]] = count
    return result


class FakeService:
    """Answers the range requests from a table, and records the prefixes."""

    def __init__(self, table: dict[str, dict[str, int]] | None = None):
        self.table = table or {}
        self.prefixes: list[str] = []

    def __call__(self, prefix: str) -> str:
        self.prefixes.append(prefix)
        lines = [
            f"{suffix}:{count}"
            for suffix, count in self.table.get(prefix, {}).items()
        ]
        return "\r\n".join(lines)


@functools.cache
def colliding_passwords() -> tuple[str, str]:
    """Return two different passwords whose hashes share the prefix."""
    seen: dict[str, str] = {}
    for number in range(200_000):
        password = f"pw-{number}"
        prefix = digest(password)[:5]
        if prefix in seen:
            return seen[prefix], password
        seen[prefix] = password
    raise AssertionError("no two passwords share a prefix")


def distinct_prefix_passwords() -> tuple[str, str]:
    """Return two passwords whose hashes do not share the prefix."""
    first, second = "pw-first-password", "pw-second-password"
    assert digest(first)[:5] != digest(second)[:5]
    return first, second


# What leaves the computer


def test_only_five_characters_of_the_hash_are_sent():
    fetch = FakeService()
    secret = "correct horse battery"

    breach.check([credential(secret)], fetch)

    assert len(fetch.prefixes) == 1
    assert PREFIX.match(fetch.prefixes[0])
    assert fetch.prefixes[0] == digest(secret)[:5]


def test_every_argument_passed_to_fetch_is_a_five_digit_prefix():
    fetch = FakeService()
    passwords = distinct_prefix_passwords()

    breach.check([credential(item) for item in passwords], fetch)

    assert fetch.prefixes
    assert all(PREFIX.match(prefix) for prefix in fetch.prefixes)


def test_password_and_full_hash_never_reach_fetch():
    fetch = FakeService()
    secret = "correct horse battery"

    breach.check([credential(secret)], fetch)

    sent = " ".join(fetch.prefixes)
    assert secret not in sent
    assert digest(secret) not in sent
    assert digest(secret)[5:] not in sent


# Reading the answers


def test_found_password_is_reported_with_its_count():
    secret = "password123"
    fetch = FakeService(answer((secret, 4242)))
    item = credential(secret, "Bank", username="ana")

    report = breach.check([item], fetch)

    assert report.checked == 1
    [finding] = report.found
    assert finding.credential_id == item.id
    assert finding.name == "Bank"
    assert finding.username == "ana"
    assert finding.count == 4242


def test_password_not_in_the_answer_is_not_found():
    fetch = FakeService(answer(("some other password", 9)))

    report = breach.check([credential("not leaked")], fetch)

    assert report.checked == 1
    assert report.found == []


def test_padding_lines_with_count_zero_are_ignored():
    secret = "padded"
    value = digest(secret)
    table = {value[:5]: {value[5:]: 0}}

    report = breach.check([credential(secret)], FakeService(table))

    assert report.found == []


def test_answer_lines_are_read_with_crlf_and_lower_case_suffix():
    secret = "lower case"
    value = digest(secret)

    def fetch(prefix: str) -> str:
        return f"junk line\r\n{value[5:].lower()}:7\r\n"

    report = breach.check([credential(secret)], fetch)

    assert [finding.count for finding in report.found] == [7]


def test_credentials_with_the_same_prefix_share_one_request():
    first, second = colliding_passwords()
    fetch = FakeService(answer((first, 3), (second, 11)))
    one = credential(first, "One")
    two = credential(second, "Two")

    report = breach.check([one, two], fetch)

    assert fetch.prefixes == [digest(first)[:5]]
    counts = {item.credential_id: item.count for item in report.found}
    assert counts == {one.id: 3, two.id: 11}


def test_report_is_sorted_by_count_then_name():
    passwords = ["alpha-pw", "beta-pw", "gamma-pw"]
    fetch = FakeService(answer((passwords[0], 5), (passwords[1], 50)))
    fetch.table.update(answer((passwords[2], 7)))
    items = [
        credential(passwords[0], "Zeta"),
        credential(passwords[1], "Alpha"),
        credential(passwords[2], "Mid"),
    ]

    report = breach.check(items, fetch)

    assert [finding.count for finding in report.found] == [50, 7, 5]
    assert [finding.name for finding in report.found] == [
        "Alpha",
        "Mid",
        "Zeta",
    ]


# Credentials left out


def test_trashed_credential_is_left_out():
    secret = "trashed one"
    fetch = FakeService()

    report = breach.check(
        [credential(secret, deleted_at="2026-12-01T00:00:00+00:00")], fetch
    )

    assert report.checked == 0
    assert fetch.prefixes == []


def test_credential_without_password_is_left_out():
    fetch = FakeService()

    report = breach.check([credential("")], fetch)

    assert report.checked == 0
    assert fetch.prefixes == []


def test_structure_without_a_password_field_is_left_out():
    kind = next(
        item.kind
        for item in STRUCTURES
        if "password" not in field_keys(item.kind)
    )
    fetch = FakeService()

    report = breach.check([credential("has no field", kind=kind)], fetch)

    assert report.checked == 0
    assert fetch.prefixes == []


def test_no_credentials_means_no_request_and_an_empty_report():
    fetch = FakeService()

    report = breach.check([], fetch)

    assert report == breach.BreachReport(0, [])
    assert fetch.prefixes == []


# Progress and cancellation


def test_progress_counts_the_requests_done_and_total():
    first, second = distinct_prefix_passwords()
    progress: list[tuple[int, int]] = []

    breach.check(
        [credential(first), credential(second)],
        FakeService(),
        progress=lambda done, total: progress.append((done, total)),
    )

    assert progress == [(1, 2), (2, 2)]


def test_cancelled_check_stops_before_the_next_request():
    fetch = FakeService()

    with pytest.raises(breach.BreachCancelled):
        breach.check([credential("stop me")], fetch, cancelled=lambda: True)

    assert fetch.prefixes == []


def test_cancelled_is_a_breach_error():
    assert issubclass(breach.BreachCancelled, breach.BreachError)


def test_error_of_fetch_is_passed_on():
    def fetch(prefix: str) -> str:
        raise breach.BreachError("the leak service could not be reached")

    with pytest.raises(breach.BreachError):
        breach.check([credential("anything")], fetch)


# The saved data


def test_report_round_trips_through_its_data():
    secret = "round trip"
    fetch = FakeService(answer((secret, 12)))
    report = breach.check([credential(secret, "Mail")], fetch)

    restored = breach.BreachReport.from_data(report.to_data())

    assert restored == report


def test_report_data_is_plain_and_json_serialisable():
    secret = "plain data"
    report = breach.check(
        [credential(secret)], FakeService(answer((secret, 1)))
    )

    data = report.to_data()

    assert json.loads(json.dumps(data)) == data
    assert data["source"] == "haveibeenpwned"


def test_report_data_holds_no_password_or_hash():
    secret = "never in the report"
    report = breach.check(
        [credential(secret)], FakeService(answer((secret, 2)))
    )

    text = json.dumps(report.to_data()) + repr(report)

    assert secret not in text
    assert digest(secret) not in text
    assert digest(secret)[5:] not in text


@pytest.mark.parametrize(
    "data",
    [
        {},
        {"checked": 1},
        {"checked": "many", "found": []},
        {"checked": 1, "found": "none"},
        {
            "checked": 1,
            "found": [{"id": "not-a-uuid", "name": "a", "count": 1}],
        },
        {"checked": 1, "found": [{"id": str(uuid.uuid4()), "name": "a"}]},
        {
            "checked": 1,
            "found": [{"id": str(uuid.uuid4()), "name": "a", "count": "x"}],
        },
        {"checked": 1, "found": [None]},
        None,
    ],
)
def test_invalid_data_is_refused(data):
    with pytest.raises(breach.BreachError):
        breach.BreachReport.from_data(data)


# The HTTP function


def _client_factory(monkeypatch, handler):
    """Make the default client of ``http_fetch`` use a mock transport."""
    real_client = httpx.Client

    def make(**kwargs):
        return real_client(transport=httpx.MockTransport(handler), **kwargs)

    monkeypatch.setattr(breach.httpx, "Client", make)


def test_http_fetch_asks_the_range_url_with_padding_and_generic_agent(
    monkeypatch,
):
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200, text="0018A45C4D1DEF81644B54AB7F969B88D65:1"
        )

    _client_factory(monkeypatch, handler)
    fetch = breach.http_fetch()

    body = fetch("21BD1")

    [request] = seen
    assert request.method == "GET"
    assert str(request.url) == breach.RANGE_URL + "21BD1"
    assert str(request.url) == "https://api.pwnedpasswords.com/range/21BD1"
    assert request.headers["Add-Padding"] == "true"
    assert request.headers["User-Agent"] == "MySecurePasswords"
    assert "0018A45C4D1DEF81644B54AB7F969B88D65:1" in body


def test_http_fetch_sends_no_cookie_or_personal_header(monkeypatch):
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, text="")

    _client_factory(monkeypatch, handler)

    breach.http_fetch()("ABCDE")

    [request] = seen
    assert "cookie" not in request.headers
    assert "authorization" not in request.headers


def test_http_fetch_with_an_injected_client_uses_that_client():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="ABC:3")

    client = httpx.Client(transport=httpx.MockTransport(handler))
    try:
        assert breach.http_fetch(client)("00000") == "ABC:3"
    finally:
        client.close()


@pytest.mark.parametrize("status", [404, 429, 500, 503])
def test_http_error_status_is_a_breach_error(monkeypatch, status):
    _client_factory(
        monkeypatch, lambda request: httpx.Response(status, text="no")
    )

    with pytest.raises(breach.BreachError):
        breach.http_fetch()("ABCDE")


def test_network_error_is_a_breach_error(monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("offline", request=request)

    _client_factory(monkeypatch, handler)

    with pytest.raises(breach.BreachError):
        breach.http_fetch()("ABCDE")


def test_check_with_http_fetch_reports_a_found_password(monkeypatch):
    secret = "over the wire"
    value = digest(secret)

    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url).endswith("/" + value[:5])
        return httpx.Response(200, text=f"{value[5:]}:99\r\nFFFFF:1")

    _client_factory(monkeypatch, handler)

    report = breach.check([credential(secret)], breach.http_fetch())

    assert [finding.count for finding in report.found] == [99]
