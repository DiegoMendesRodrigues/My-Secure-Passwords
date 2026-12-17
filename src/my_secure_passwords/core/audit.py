"""Security audit of the passwords of a vault.

The audit looks at the credentials that have a password and reports the
weak, reused and old ones, and those that expired or are about to. It works
on credentials already decrypted by the caller and keeps nothing: the report
holds names and counts, never a password.

Reused passwords are found by comparing keyed hashes (HMAC-SHA-256 with a
key made for each audit), so no structure that outlives the loop holds a
password in the clear.

The overall score goes from 0 to 100. It starts at 100 and loses points in
proportion to the share of credentials affected:

* a weak password weighs 1.0 per credential;
* a reused password weighs 0.8 for each credential beyond the first of its
  group;
* an expired credential weighs 0.5;
* an old password weighs 0.3;
* a credential that is about to expire weighs 0.2.
"""

import hashlib
import hmac
import os
import uuid
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from my_secure_passwords.core import structures
from my_secure_passwords.core.strength import password_score
from my_secure_passwords.models.entities import Credential, parse_time

# A password scoring below this (0 to 10) is weak.
WEAK_BELOW = 5
# A password not changed for this many days is old.
OLD_DAYS = 365
# A credential expiring within this many days is about to expire.
EXPIRING_DAYS = 30

WEIGHT_WEAK = 1.0
WEIGHT_REUSED = 0.8
WEIGHT_EXPIRED = 0.5
WEIGHT_OLD = 0.3
WEIGHT_EXPIRING = 0.2

# Grades by the lowest score that earns them.
EXCELLENT = "excellent"
GOOD = "good"
FAIR = "fair"
POOR = "poor"
NONE = "none"
_GRADES = ((90, EXCELLENT), (75, GOOD), (50, FAIR), (0, POOR))


@dataclass(frozen=True)
class Item:
    """A credential named by a finding; it never carries a password."""

    credential_id: uuid.UUID
    name: str
    username: str = ""
    score: int = 0
    days: int = 0


@dataclass
class AuditReport:
    """What the audit found."""

    total: int = 0
    weak: list[Item] = field(default_factory=list)
    reused: list[list[Item]] = field(default_factory=list)
    old: list[Item] = field(default_factory=list)
    expired: list[Item] = field(default_factory=list)
    expiring: list[Item] = field(default_factory=list)
    score: int = 100
    grade: str = NONE

    @property
    def reused_count(self) -> int:
        """Return how many credentials share a password with another."""
        return sum(len(group) for group in self.reused)

    @property
    def issues(self) -> int:
        """Return the number of findings of every kind."""
        return (
            len(self.weak)
            + self.reused_count
            + len(self.old)
            + len(self.expired)
            + len(self.expiring)
        )


def grade_of(score: int) -> str:
    """Return the grade that a score earns."""
    for lowest, grade in _GRADES:
        if score >= lowest:
            return grade
    return POOR


def audits(credential: Credential) -> bool:
    """Tell whether a credential is part of the audit."""
    return (
        not credential.deleted
        and bool(credential.password)
        and "password" in structures.field_keys(credential.kind)
    )


def audit(
    credentials: Iterable[Credential],
    now: datetime | None = None,
    *,
    weak_below: int = WEAK_BELOW,
    old_days: int = OLD_DAYS,
    expiring_days: int = EXPIRING_DAYS,
) -> AuditReport:
    """Audit the passwords of some credentials.

    Args:
        credentials: Decrypted credentials; the ones in the trash and the
            ones without a password are left out.
        now: The current time, for the tests.
        weak_below: A score under this is weak.
        old_days: Older than this many days is old.
        expiring_days: Expiring within this many days is about to expire.
    """
    now = now or datetime.now(UTC)
    scoped = [item for item in credentials if audits(item)]
    report = AuditReport(total=len(scoped))
    key = os.urandom(32)
    groups: dict[bytes, list[Item]] = {}
    for credential in scoped:
        score = password_score(
            credential.password,
            (credential.name, credential.username, credential.url),
        )
        item = Item(credential.id, credential.name, credential.username, score)
        if score < weak_below:
            report.weak.append(item)
        digest = hmac.new(
            key, credential.password.encode("utf-8"), hashlib.sha256
        ).digest()
        groups.setdefault(digest, []).append(item)
        changed = parse_time(credential.password_changed_at) or (
            credential.updated_at
        )
        if changed is not None:
            age = (now - changed).days
            if age > old_days:
                report.old.append(
                    Item(
                        credential.id,
                        credential.name,
                        credential.username,
                        score,
                        age,
                    )
                )
        expires = parse_time(credential.expires_at)
        if expires is not None:
            if expires <= now:
                report.expired.append(
                    Item(
                        credential.id,
                        credential.name,
                        credential.username,
                        score,
                        (now - expires).days,
                    )
                )
            elif expires <= now + timedelta(days=expiring_days):
                report.expiring.append(
                    Item(
                        credential.id,
                        credential.name,
                        credential.username,
                        score,
                        (expires - now).days,
                    )
                )
    report.reused = [group for group in groups.values() if len(group) > 1]
    report.score, report.grade = _overall(report)
    return report


def _overall(report: AuditReport) -> tuple[int, str]:
    """Compute the overall score and its grade."""
    if report.total == 0:
        return 100, NONE
    penalty = (
        WEIGHT_WEAK * len(report.weak)
        + WEIGHT_REUSED * sum(len(group) - 1 for group in report.reused)
        + WEIGHT_EXPIRED * len(report.expired)
        + WEIGHT_OLD * len(report.old)
        + WEIGHT_EXPIRING * len(report.expiring)
    )
    score = max(0, round(100 - 100 * penalty / report.total))
    return score, grade_of(score)
