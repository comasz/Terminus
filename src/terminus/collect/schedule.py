"""The collection schedule: a five-field cron expression, read in UTC.

``[collection] schedule_cron`` says when scheduled pulls run. The expression has the usual
five fields (minute, hour, day of month, month, day of week). Each field is a list of
items separated by commas; an item is ``*``, a number, a range ``a-b``, and either of the
last two or ``*`` may be followed by ``/step``. Month and weekday names (``jan``, ``mon``)
are accepted in the month and weekday fields, and ``7`` means Sunday as well as ``0``.

Two things are decided here on purpose, so a schedule never means something the operator
did not write:

- Times are UTC, like snapshot ids, whatever the machine's time zone is.
- When both day of month and day of week are restricted, a day matches if either does (the
  traditional cron rule); when one of them is ``*``, only the other one counts.

Anything else is an error: shortcuts such as ``@daily``, seconds, empty items, reversed
ranges, a step of zero, values out of range, and an expression that can never match (for
example ``0 0 31 2 *``). Nothing here talks to a device.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta

MAX_EXPRESSION_LENGTH = 200
_SEARCH_DAYS = 366 * 9  # covers the longest gap between two 29 Februarys (2096 to 2104)

_NUMBER = re.compile(r"[0-9]{1,2}")
_MONTHS = ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec")
_WEEKDAYS = ("sun", "mon", "tue", "wed", "thu", "fri", "sat")


class ScheduleError(ValueError):
    """The schedule expression is not usable. The message says why."""


@dataclass(frozen=True)
class _Field:
    label: str
    low: int
    high: int
    names: tuple[str, ...] = ()
    first_name: int = 0  # the number of the first name (months start at 1, weekdays at 0)


_MINUTE = _Field("minute", 0, 59)
_HOUR = _Field("hour", 0, 23)
_DAY = _Field("day of month", 1, 31)
_MONTH = _Field("month", 1, 12, _MONTHS, 1)
_WEEKDAY = _Field("day of week", 0, 7, _WEEKDAYS, 0)


def _value(text: str, spec: _Field) -> int:
    if _NUMBER.fullmatch(text):
        number = int(text)
    elif spec.names and text.lower() in spec.names:
        number = spec.names.index(text.lower()) + spec.first_name
    else:
        raise ScheduleError(f"{spec.label}: {text!r} is not a number or name")
    if not spec.low <= number <= spec.high:
        raise ScheduleError(f"{spec.label}: {number} is outside {spec.low}-{spec.high}")
    return number


def _parse_field(text: str, spec: _Field) -> frozenset[int]:
    values: set[int] = set()
    for item in text.split(","):
        if not item:
            raise ScheduleError(f"{spec.label}: empty item in {text!r}")
        body, slash, step_text = item.partition("/")
        step = 1
        if slash:
            if not _NUMBER.fullmatch(step_text) or int(step_text) < 1:
                raise ScheduleError(f"{spec.label}: the step in {item!r} must be 1 or more")
            step = int(step_text)
        if body == "*":
            start, end = spec.low, spec.high
        else:
            low_text, dash, high_text = body.partition("-")
            start = _value(low_text, spec)
            if dash:
                end = _value(high_text, spec)
                if end < start:
                    raise ScheduleError(f"{spec.label}: the range {body!r} runs backwards")
            elif slash:
                raise ScheduleError(f"{spec.label}: {item!r} needs a range or * before the step")
            else:
                end = start
        values.update(range(start, end + 1, step))
    return frozenset(values)


def _ceil_minute(moment: datetime) -> datetime:
    floor = moment.replace(second=0, microsecond=0)
    return floor if floor == moment else floor + timedelta(minutes=1)


@dataclass(frozen=True)
class CronSchedule:
    """A parsed schedule. Build it with :meth:`parse`."""

    expression: str
    minutes: tuple[int, ...]
    hours: tuple[int, ...]
    days_of_month: frozenset[int]
    months: frozenset[int]
    days_of_week: frozenset[int]  # 0 is Sunday
    day_of_month_any: bool
    day_of_week_any: bool

    @classmethod
    def parse(cls, expression: str) -> CronSchedule:
        """Read ``expression``. Raises :class:`ScheduleError` if it is not usable."""
        if not isinstance(expression, str):
            raise ScheduleError("the schedule must be text")
        if len(expression) > MAX_EXPRESSION_LENGTH:
            raise ScheduleError(f"the schedule is longer than {MAX_EXPRESSION_LENGTH} characters")
        words = expression.split()
        if len(words) != 5:
            raise ScheduleError(
                "the schedule needs five fields: minute hour day-of-month month day-of-week"
            )
        if not expression.isascii():
            raise ScheduleError("the schedule may only hold ASCII characters")
        weekdays = {0 if day == 7 else day for day in _parse_field(words[4], _WEEKDAY)}
        schedule = cls(
            expression=" ".join(words),
            minutes=tuple(sorted(_parse_field(words[0], _MINUTE))),
            hours=tuple(sorted(_parse_field(words[1], _HOUR))),
            days_of_month=_parse_field(words[2], _DAY),
            months=_parse_field(words[3], _MONTH),
            days_of_week=frozenset(weekdays),
            day_of_month_any=words[2].startswith("*"),
            day_of_week_any=words[4].startswith("*"),
        )
        try:
            schedule.next_at_or_after(datetime(2000, 1, 1, tzinfo=UTC))
        except ScheduleError:
            raise ScheduleError(f"the schedule {schedule.expression!r} never matches") from None
        return schedule

    def _day_matches(self, day: date) -> bool:
        if day.month not in self.months:
            return False
        in_month = day.day in self.days_of_month
        in_week = (day.isoweekday() % 7) in self.days_of_week
        if self.day_of_month_any or self.day_of_week_any:
            return in_month and in_week
        return in_month or in_week

    def matches(self, moment: datetime) -> bool:
        """True when ``moment`` (timezone-aware, read in UTC) is a minute the schedule names."""
        utc = _utc(moment)
        return (
            utc.second == 0
            and utc.microsecond == 0
            and utc.minute in self.minutes
            and utc.hour in self.hours
            and self._day_matches(utc.date())
        )

    def next_at_or_after(self, moment: datetime) -> datetime:
        """The first scheduled minute that is ``moment`` or later, as a UTC time.

        A ``moment`` that is not on a whole minute counts as the next whole minute.
        Raises :class:`ScheduleError` when nothing matches in the next nine years.
        """
        start = _ceil_minute(_utc(moment))
        try:
            for offset in range(_SEARCH_DAYS):
                day = start.date() + timedelta(days=offset)
                if not self._day_matches(day):
                    continue
                for hour in self.hours:
                    for minute in self.minutes:
                        candidate = datetime(day.year, day.month, day.day, hour, minute, tzinfo=UTC)
                        if candidate >= start:
                            return candidate
        except OverflowError:
            pass
        raise ScheduleError(f"the schedule {self.expression!r} has no run after {moment}")


def _utc(moment: datetime) -> datetime:
    if moment.tzinfo is None:
        raise ScheduleError("a schedule time must have a time zone")
    return moment.astimezone(UTC)
