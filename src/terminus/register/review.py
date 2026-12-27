"""Which register entries hold today, which are about to lapse, and which need a second look.

An entry holds from its ``approved`` date up to and including its ``expires`` date. The caller
passes in today's date (the module never reads a clock), so a test or a report can ask about
any day. Nothing here switches an entry off early: an entry that lasts too long or covers too
much is *reported*, and still holds until its expiry date. Only people edit the register.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from enum import StrEnum

from terminus.register.model import Entry, NetworkEndpoint, Register, Service
from terminus.register.parse import RegisterError
from terminus.settings import RegisterSettings, Settings

#: Upper bound for the day counts in the settings (about ten years).
MAX_DAYS = 3650


class EntryState(StrEnum):
    """Where an entry stands on a given day."""

    NOT_YET_APPROVED = "not_yet_approved"  # ``approved`` is still ahead: approves nothing yet
    ACTIVE = "active"
    EXPIRING_SOON = "expiring_soon"  # holds, with ``warn_days`` or fewer days left
    EXPIRED = "expired"  # the day after ``expires`` or later: approves nothing

    @property
    def holds(self) -> bool:
        return self in (EntryState.ACTIVE, EntryState.EXPIRING_SOON)


class ConcernKind(StrEnum):
    """Why an entry that may well hold still deserves a review."""

    LIFETIME_TOO_LONG = "lifetime_too_long"
    WIDE_NETWORK = "wide_network"
    WIDE_PORTS = "wide_ports"


@dataclass(frozen=True)
class Concern:
    """One reason to review an entry, in a sentence that can go straight into a report."""

    kind: ConcernKind
    detail: str


@dataclass(frozen=True)
class ReviewRules:
    """The register settings, checked."""

    warn_days: int
    max_lifetime_days: int
    wide_ipv4_prefix_length: int
    wide_ipv6_prefix_length: int
    wide_port_count: int


@dataclass(frozen=True)
class EntryReview:
    """One entry on one day.

    Exactly one of the three day counts is set, by state: ``starts_in_days`` for an entry not
    yet approved, ``days_left`` for one that holds (0 on its last day), ``days_expired`` for an
    expired one (1 the day after its expiry).
    """

    entry: Entry
    state: EntryState
    starts_in_days: int | None
    days_left: int | None
    days_expired: int | None
    concerns: tuple[Concern, ...]

    @property
    def holds(self) -> bool:
        return self.state.holds


@dataclass(frozen=True)
class RegisterReview:
    """Every entry of a register reviewed for one day, in file order."""

    day: date
    entries: tuple[EntryReview, ...]

    def get(self, entry_id: str) -> EntryReview | None:
        return next((r for r in self.entries if r.entry.id == entry_id), None)

    @property
    def holding(self) -> tuple[EntryReview, ...]:
        """Entries that approve traffic on ``day``."""
        return tuple(r for r in self.entries if r.holds)

    @property
    def expiring_soon(self) -> tuple[EntryReview, ...]:
        """Soonest to lapse first."""
        found = (r for r in self.entries if r.state is EntryState.EXPIRING_SOON)
        return tuple(sorted(found, key=lambda r: (r.entry.expires, r.entry.id)))

    @property
    def expired(self) -> tuple[EntryReview, ...]:
        """Most recently lapsed first."""
        found = (r for r in self.entries if r.state is EntryState.EXPIRED)
        return tuple(sorted(found, key=lambda r: (-r.entry.expires.toordinal(), r.entry.id)))

    @property
    def not_yet_approved(self) -> tuple[EntryReview, ...]:
        """Soonest to start first."""
        found = (r for r in self.entries if r.state is EntryState.NOT_YET_APPROVED)
        return tuple(sorted(found, key=lambda r: (r.entry.approved, r.entry.id)))

    @property
    def with_concerns(self) -> tuple[EntryReview, ...]:
        """Entries to look at again, whatever their state, in file order."""
        return tuple(r for r in self.entries if r.concerns)


def load_review_rules(settings: Settings) -> ReviewRules:
    """The ``[register]`` settings, or a :class:`RegisterError` listing every bad value."""
    s: RegisterSettings = settings.register
    problems: list[str] = []

    def check(name: str, value: int, low: int, high: int) -> None:
        if not low <= value <= high:
            problems.append(f"[register] {name} must be from {low} to {high}")

    check("warn_days", s.warn_days, 0, MAX_DAYS)
    check("max_lifetime_days", s.max_lifetime_days, 1, MAX_DAYS)
    check("wide_ipv4_prefix_length", s.wide_ipv4_prefix_length, 1, 32)
    check("wide_ipv6_prefix_length", s.wide_ipv6_prefix_length, 1, 128)
    check("wide_port_count", s.wide_port_count, 1, 65535)
    if problems:
        raise RegisterError(tuple(problems))
    return ReviewRules(
        warn_days=s.warn_days,
        max_lifetime_days=s.max_lifetime_days,
        wide_ipv4_prefix_length=s.wide_ipv4_prefix_length,
        wide_ipv6_prefix_length=s.wide_ipv6_prefix_length,
        wide_port_count=s.wide_port_count,
    )


def review_register(register: Register, day: date, rules: ReviewRules) -> RegisterReview:
    """Review every entry of ``register`` as of ``day`` (a date the caller took from its clock)."""
    return RegisterReview(day, tuple(review_entry(entry, day, rules) for entry in register))


def review_entry(entry: Entry, day: date, rules: ReviewRules) -> EntryReview:
    """Review one entry as of ``day``."""
    starts_in: int | None = None
    left: int | None = None
    expired: int | None = None
    if day < entry.approved:
        state = EntryState.NOT_YET_APPROVED
        starts_in = (entry.approved - day).days
    elif day > entry.expires:
        state = EntryState.EXPIRED
        expired = (day - entry.expires).days
    else:
        left = (entry.expires - day).days
        state = EntryState.EXPIRING_SOON if left <= rules.warn_days else EntryState.ACTIVE
    return EntryReview(entry, state, starts_in, left, expired, _concerns(entry, rules))


def _concerns(entry: Entry, rules: ReviewRules) -> tuple[Concern, ...]:
    found: list[Concern] = []
    lifetime = (entry.expires - entry.approved).days
    if lifetime > rules.max_lifetime_days:
        found.append(
            Concern(
                ConcernKind.LIFETIME_TOO_LONG,
                f"it is approved for {lifetime} days; the most before a review is "
                f"{rules.max_lifetime_days}",
            )
        )
    for role, endpoint in (("source", entry.source), ("destination", entry.destination)):
        if isinstance(endpoint, NetworkEndpoint):
            limit = (
                rules.wide_ipv4_prefix_length
                if endpoint.network.version == 4
                else rules.wide_ipv6_prefix_length
            )
            if endpoint.network.prefixlen < limit:
                found.append(
                    Concern(
                        ConcernKind.WIDE_NETWORK,
                        f"the {role} {endpoint.network} is wider than /{limit}",
                    )
                )
    for service in entry.services:
        count = _port_count(service)
        if count > rules.wide_port_count:
            found.append(
                Concern(
                    ConcernKind.WIDE_PORTS,
                    f"{service.describe()} covers {count} ports; the most before a review "
                    f"is {rules.wide_port_count}",
                )
            )
    return tuple(found)


def _port_count(service: Service) -> int:
    return sum(r.last - r.first + 1 for r in service.ports)
