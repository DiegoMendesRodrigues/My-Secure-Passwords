"""Tests of the security audit of the passwords."""

import dataclasses
import uuid
from datetime import UTC, datetime, timedelta

import pytest

from my_secure_passwords.core import audit
from my_secure_passwords.core.strength import password_score
from my_secure_passwords.models.entities import Credential, format_time

NOW = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)
STRONG = "x7#Qp!2vLm$9Rt&Wz4Nb^Kd"
OTHER_STRONG = "Gh4#Lm9$Qw2!Zx7&Vb5^Nt8*Rp"
WEAK = "123456"


def _credential(
    name: str = "Mail",
    password: str = STRONG,
    *,
    username: str = "ana",
    url: str = "",
    kind: str = "web_login",
    deleted_at: str = "",
    expires_at: str = "",
    changed_days_ago: int | None = None,
    updated_days_ago: int | None = None,
    fields: dict[str, str] | None = None,
) -> Credential:
    """Build a decrypted credential for the audit."""
    changed = (
        format_time(NOW - timedelta(days=changed_days_ago))
        if changed_days_ago is not None
        else ""
    )
    updated = (
        NOW - timedelta(days=updated_days_ago)
        if updated_days_ago is not None
        else None
    )
    return Credential(
        id=uuid.uuid4(),
        category_id=uuid.uuid4(),
        name=name,
        icon="key-round",
        url=url,
        username=username,
        password=password,
        updated_at=updated,
        expires_at=expires_at,
        deleted_at=deleted_at,
        kind=kind,
        password_changed_at=changed,
        fields=fields or {},
    )


def _distinct(number: int) -> str:
    """Return a strong password that differs for every number."""
    return f"x7#Qp!2vLm$9Rt&Wz4Nb^Kd{number}"


def _in_days(days: int) -> str:
    return format_time(NOW + timedelta(days=days))


def _ago(days: int) -> str:
    return format_time(NOW - timedelta(days=days))


# Empty vault and overall score


def test_empty_vault_scores_full_marks_without_a_grade():
    report = audit.audit([], NOW)
    assert report.total == 0
    assert report.score == 100
    assert report.grade == audit.NONE
    assert report.issues == 0


def test_strong_credentials_without_findings_score_excellent():
    report = audit.audit(
        [_credential("A", STRONG), _credential("B", OTHER_STRONG)], NOW
    )
    assert report.total == 2
    assert report.issues == 0
    assert report.score == 100
    assert report.grade == audit.EXCELLENT


def test_one_weak_password_out_of_four_scores_seventy_five():
    credentials = [
        _credential("A", WEAK),
        _credential("B", STRONG),
        _credential("C", OTHER_STRONG),
        _credential("D", "Rt9!Qz#Lm2$Wx6&Vn8^Bk3*Hy"),
    ]
    report = audit.audit(credentials, NOW)
    assert len(report.weak) == 1
    assert report.score == 75
    assert report.grade == audit.GOOD


def test_single_weak_password_scores_zero_as_poor():
    report = audit.audit([_credential("A", WEAK)], NOW)
    assert report.score == 0
    assert report.grade == audit.POOR


def test_reused_pair_of_four_weighs_point_eight_each():
    credentials = [
        _credential("A", STRONG),
        _credential("B", STRONG),
        _credential("C", OTHER_STRONG),
        _credential("D", "Rt9!Qz#Lm2$Wx6&Vn8^Bk3*Hy"),
    ]
    report = audit.audit(credentials, NOW)
    # One credential beyond the first of the group weighs 0.8 of four.
    assert report.score == 80
    assert report.grade == audit.GOOD


def test_expired_credential_of_two_weighs_half():
    expired = _credential("A", STRONG, expires_at=_ago(3))
    report = audit.audit([expired, _credential("B", OTHER_STRONG)], NOW)
    assert report.score == 75


def test_old_password_of_ten_weighs_three_tenths():
    old = _credential("A", _distinct(0), changed_days_ago=400)
    others = [_credential(f"C{n}", _distinct(n)) for n in range(1, 10)]
    report = audit.audit([old, *others], NOW)
    # 0.3 of ten is 3 points off a hundred.
    assert report.score == 97


def test_about_to_expire_of_five_weighs_one_fifth():
    expiring = _credential("A", _distinct(0), expires_at=_in_days(5))
    others = [_credential(f"C{n}", _distinct(n)) for n in range(1, 5)]
    report = audit.audit([expiring, *others], NOW)
    # 0.2 of five is 4 points off a hundred.
    assert report.score == 96


def test_score_never_goes_below_zero():
    credential = _credential("A", WEAK, expires_at=_ago(1))
    report = audit.audit([credential], NOW)
    assert report.score == 0


@pytest.mark.parametrize(
    ("score", "grade"),
    [
        (100, audit.EXCELLENT),
        (90, audit.EXCELLENT),
        (89, audit.GOOD),
        (75, audit.GOOD),
        (74, audit.FAIR),
        (50, audit.FAIR),
        (49, audit.POOR),
        (0, audit.POOR),
    ],
)
def test_grade_bands(score, grade):
    assert audit.grade_of(score) == grade


# Weak passwords


def test_weak_password_is_reported_with_its_score():
    weak = _credential("Bank", WEAK, username="ana")
    report = audit.audit([weak, _credential("Mail", STRONG)], NOW)
    assert [item.credential_id for item in report.weak] == [weak.id]
    item = report.weak[0]
    assert item.name == "Bank"
    assert item.username == "ana"
    assert item.score < audit.WEAK_BELOW


def test_strong_password_is_not_weak():
    report = audit.audit([_credential("Mail", STRONG)], NOW)
    assert report.weak == []


def test_weak_below_is_a_strict_limit():
    credential = _credential("Mail", STRONG)
    score = password_score(
        STRONG, (credential.name, credential.username, credential.url)
    )
    at_limit = audit.audit([credential], NOW, weak_below=score)
    above = audit.audit([credential], NOW, weak_below=score + 1)
    assert at_limit.weak == []
    assert [item.credential_id for item in above.weak] == [credential.id]


def test_name_user_and_url_are_hints_for_the_strength():
    credential = _credential(
        "Mail", "ana-ana-ana-2026", username="ana", url="ana.example.com"
    )
    # Forcing every credential into the list shows the score it got.
    report = audit.audit([credential], NOW, weak_below=11)
    expected = password_score(
        "ana-ana-ana-2026", ("Mail", "ana", "ana.example.com")
    )
    assert report.weak[0].score == expected


# Reused passwords


def test_same_password_in_two_credentials_forms_one_group():
    first = _credential("A", STRONG)
    second = _credential("B", STRONG)
    report = audit.audit([first, second, _credential("C", OTHER_STRONG)], NOW)
    assert len(report.reused) == 1
    assert {item.credential_id for item in report.reused[0]} == {
        first.id,
        second.id,
    }
    assert report.reused_count == 2


def test_unique_passwords_are_not_reused():
    report = audit.audit(
        [_credential("A", STRONG), _credential("B", OTHER_STRONG)], NOW
    )
    assert report.reused == []
    assert report.reused_count == 0


def test_groups_keep_each_password_apart():
    report = audit.audit(
        [
            _credential("A", STRONG),
            _credential("B", STRONG),
            _credential("C", OTHER_STRONG),
            _credential("D", OTHER_STRONG),
        ],
        NOW,
    )
    assert sorted(len(group) for group in report.reused) == [2, 2]
    assert report.reused_count == 4


# Old passwords


def test_password_changed_366_days_ago_is_old():
    credential = _credential("A", STRONG, changed_days_ago=366)
    report = audit.audit([credential], NOW)
    assert [item.credential_id for item in report.old] == [credential.id]
    assert report.old[0].days == 366


def test_password_changed_exactly_365_days_ago_is_not_old():
    credential = _credential("A", STRONG, changed_days_ago=365)
    report = audit.audit([credential], NOW)
    assert report.old == []


def test_password_without_change_date_is_dated_by_its_update():
    credential = _credential("A", STRONG, updated_days_ago=400)
    report = audit.audit([credential], NOW)
    assert [item.credential_id for item in report.old] == [credential.id]


def test_change_date_wins_over_the_update_date():
    credential = _credential(
        "A", STRONG, changed_days_ago=10, updated_days_ago=800
    )
    report = audit.audit([credential], NOW)
    assert report.old == []


def test_credential_without_any_date_is_not_old():
    report = audit.audit([_credential("A", STRONG)], NOW)
    assert report.old == []


def test_custom_old_days_is_used():
    credential = _credential("A", STRONG, changed_days_ago=20)
    report = audit.audit([credential], NOW, old_days=10)
    assert [item.credential_id for item in report.old] == [credential.id]


# Expired and about to expire


def test_credential_expired_three_days_ago_is_expired():
    credential = _credential("A", STRONG, expires_at=_ago(3))
    report = audit.audit([credential], NOW)
    assert [item.credential_id for item in report.expired] == [credential.id]
    assert report.expired[0].days == 3
    assert report.expiring == []


def test_expiry_at_the_current_moment_counts_as_expired():
    credential = _credential("A", STRONG, expires_at=format_time(NOW))
    report = audit.audit([credential], NOW)
    assert len(report.expired) == 1


def test_expiring_in_ten_days_is_about_to_expire():
    credential = _credential("A", STRONG, expires_at=_in_days(10))
    report = audit.audit([credential], NOW)
    assert [item.credential_id for item in report.expiring] == [credential.id]
    assert report.expiring[0].days == 10
    assert report.expired == []


def test_expiry_exactly_at_the_limit_is_about_to_expire():
    credential = _credential("A", STRONG, expires_at=_in_days(30))
    report = audit.audit([credential], NOW)
    assert len(report.expiring) == 1


def test_expiry_past_the_limit_is_not_reported():
    credential = _credential("A", STRONG, expires_at=_in_days(31))
    report = audit.audit([credential], NOW)
    assert report.expiring == []
    assert report.expired == []


def test_credential_without_expiry_is_not_reported():
    report = audit.audit([_credential("A", STRONG)], NOW)
    assert report.expired == []
    assert report.expiring == []


def test_custom_expiring_days_is_used():
    credential = _credential("A", STRONG, expires_at=_in_days(10))
    report = audit.audit([credential], NOW, expiring_days=5)
    assert report.expiring == []


# What is left out


def test_credential_in_the_trash_is_ignored():
    trashed = _credential(
        "A", WEAK, deleted_at=format_time(NOW), expires_at=_ago(1)
    )
    report = audit.audit([trashed, _credential("B", STRONG)], NOW)
    assert report.total == 1
    assert report.weak == []
    assert report.expired == []


def test_credential_without_password_is_ignored():
    empty = _credential("A", "")
    report = audit.audit([empty], NOW)
    assert report.total == 0
    assert report.score == 100


def test_structure_without_password_is_ignored():
    confidential = _credential(
        "Note", WEAK, kind="confidential", fields={"content": "text"}
    )
    report = audit.audit([confidential], NOW)
    assert report.total == 0
    assert report.weak == []


def test_structure_with_password_is_checked():
    api = _credential("Token", WEAK, kind="api_key")
    report = audit.audit([api], NOW)
    assert report.total == 1
    assert len(report.weak) == 1


def test_audit_accepts_any_iterable():
    credentials = (_credential("A", WEAK), _credential("B", STRONG))
    report = audit.audit(iter(credentials), NOW)
    assert report.total == 2


def test_audit_does_not_change_the_credentials():
    credential = _credential("A", WEAK)
    before = dataclasses.replace(credential)
    audit.audit([credential], NOW)
    assert credential == before


# The report never holds a password


def test_items_have_no_password_field():
    names = {field.name for field in dataclasses.fields(audit.Item)}
    assert "password" not in names
    assert {"credential_id", "name", "username", "score", "days"} <= names


def test_report_text_does_not_contain_any_password():
    report = audit.audit(
        [
            _credential("A", WEAK, expires_at=_ago(1)),
            _credential("B", STRONG),
            _credential("C", STRONG, changed_days_ago=900),
            _credential("D", OTHER_STRONG, expires_at=_in_days(5)),
        ],
        NOW,
    )
    text = repr(report) + repr(report.weak) + repr(report.reused)
    for secret in (WEAK, STRONG, OTHER_STRONG):
        assert secret not in text


def test_report_counts_every_kind_of_finding():
    report = audit.audit(
        [
            _credential("A", WEAK, changed_days_ago=400),
            _credential("B", STRONG),
            _credential("C", STRONG),
            _credential("D", _distinct(1), expires_at=_ago(2)),
            _credential("E", _distinct(2), expires_at=_in_days(3)),
        ],
        NOW,
    )
    assert len(report.weak) == 1
    assert report.reused_count == 2
    assert len(report.old) == 1
    assert len(report.expired) == 1
    assert len(report.expiring) == 1
    assert report.issues == 6
