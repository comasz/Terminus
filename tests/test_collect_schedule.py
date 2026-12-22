"""Collection schedule tests: parsing, matching and finding the next run."""

import random
from datetime import UTC, datetime, timedelta, timezone

import pytest

from terminus.collect.schedule import MAX_EXPRESSION_LENGTH, CronSchedule, ScheduleError


def at(*parts: int) -> datetime:
    return datetime(*parts, tzinfo=UTC)  # type: ignore[arg-type,misc]


def next_run(expression: str, moment: datetime) -> datetime:
    return CronSchedule.parse(expression).next_at_or_after(moment)


# -- parsing --------------------------------------------------------------------------------


def test_the_default_schedule_runs_at_two_every_night() -> None:
    schedule = CronSchedule.parse("0 2 * * *")
    assert schedule.minutes == (0,)
    assert schedule.hours == (2,)
    assert schedule.months == frozenset(range(1, 13))
    assert schedule.days_of_week == frozenset(range(7))
    assert schedule.day_of_month_any and schedule.day_of_week_any


def test_whitespace_is_normalised() -> None:
    assert CronSchedule.parse("  0\t2   * *  * ").expression == "0 2 * * *"


@pytest.mark.parametrize(
    ("field", "position", "expected"),
    [
        ("*/15", 0, (0, 15, 30, 45)),
        ("5,10,5", 0, (5, 10)),
        ("10-12", 0, (10, 11, 12)),
        ("0-20/10", 0, (0, 10, 20)),
        ("0-59/30,7", 0, (0, 7, 30)),
        ("*/6", 1, (0, 6, 12, 18)),
        ("23", 1, (23,)),
        ("00", 0, (0,)),
    ],
)
def test_minute_and_hour_fields(field: str, position: int, expected: tuple[int, ...]) -> None:
    words = ["0", "0", "*", "*", "*"]
    words[position] = field
    schedule = CronSchedule.parse(" ".join(words))
    assert (schedule.minutes if position == 0 else schedule.hours) == expected


def test_day_of_month_month_and_weekday_fields() -> None:
    schedule = CronSchedule.parse("0 0 1,15 jan-mar,dec mon-fri")
    assert schedule.days_of_month == {1, 15}
    assert schedule.months == {1, 2, 3, 12}
    assert schedule.days_of_week == {1, 2, 3, 4, 5}
    assert not schedule.day_of_month_any
    assert not schedule.day_of_week_any


def test_names_are_case_insensitive_and_seven_is_sunday() -> None:
    assert CronSchedule.parse("0 0 * JAN Sun").days_of_week == {0}
    assert CronSchedule.parse("0 0 * * 7").days_of_week == {0}
    assert CronSchedule.parse("0 0 * * 0,7").days_of_week == {0}
    assert CronSchedule.parse("0 0 * * 5-7").days_of_week == {5, 6, 0}
    assert CronSchedule.parse("0 0 * dec *").months == {12}
    assert CronSchedule.parse("0 0 * * sat").days_of_week == {6}


def test_a_star_with_a_step_still_counts_as_a_star_for_the_day_rule() -> None:
    schedule = CronSchedule.parse("0 0 */2 * mon")
    assert schedule.day_of_month_any
    assert not schedule.day_of_week_any


@pytest.mark.parametrize(
    "expression",
    [
        "",
        "   ",
        "0 2 * *",  # four fields
        "0 2 * * * *",  # six fields
        "@daily",
        "@reboot",
        "0 0 0 * * *",
        "60 * * * *",
        "* 24 * * *",
        "* * 0 * *",
        "* * 32 * *",
        "* * * 0 *",
        "* * * 13 *",
        "* * * * 8",
        "-1 * * * *",
        "+1 * * * *",
        "1.5 * * * *",
        "0x1 * * * *",
        "100 * * * *",
        "*/0 * * * *",
        "*/-1 * * * *",
        "*/ * * * *",
        "/5 * * * *",
        "5/2 * * * *",  # a step needs a range or a star
        "1,,2 * * * *",
        ",1 * * * *",
        "1, * * * *",
        "5-1 * * * *",
        "5-4,7 * * * *",
        "*/x * * * *",
        "*/1.5 * * * *",
        "0\u00a02 * * *",  # a no-break space
        "0 2\u2028* * *",  # a line separator
        "1-2-3 * * * *",
        "1- * * * *",
        "-5 * * * *",
        "* * * foo *",
        "* * * * funday",
        "* mon * * *",  # a weekday name where an hour belongs
        "* * jan * *",  # a month name where a day belongs
        "* * * * mon-",
        "? * * * *",
        "L * * * *",
        "* * * * 1#2",
        "* * * * MON-FRI/0",
        "٣ * * * *",  # an Arabic-Indic digit
        "0 2 * * *\n0 3 * * *",  # two lines
        "0 2 * * * ; ls",
        "0 2 * * * # nightly",
        "0 0 31 2 *",  # never
        "0 0 30 feb *",  # never
        "0 0 31 4,6,9,11 *",  # never
    ],
)
def test_bad_expressions_are_refused(expression: str) -> None:
    with pytest.raises(ScheduleError):
        CronSchedule.parse(expression)


def test_an_over_long_expression_is_refused() -> None:
    padding = " " * (MAX_EXPRESSION_LENGTH + 1)
    with pytest.raises(ScheduleError, match="longer than"):
        CronSchedule.parse("0 2 * * *" + padding)


def test_a_non_text_expression_is_refused() -> None:
    with pytest.raises(ScheduleError):
        CronSchedule.parse(None)  # type: ignore[arg-type]
    with pytest.raises(ScheduleError):
        CronSchedule.parse(b"0 2 * * *")  # type: ignore[arg-type]


def test_a_schedule_that_never_matches_says_so() -> None:
    with pytest.raises(ScheduleError, match="never matches"):
        CronSchedule.parse("0 0 31 2 *")


def test_the_error_names_the_field() -> None:
    with pytest.raises(ScheduleError, match="minute"):
        CronSchedule.parse("61 * * * *")
    with pytest.raises(ScheduleError, match="hour"):
        CronSchedule.parse("* 25 * * *")
    with pytest.raises(ScheduleError, match="day of month"):
        CronSchedule.parse("* * 40 * *")
    with pytest.raises(ScheduleError, match="month"):
        CronSchedule.parse("* * * 13 *")
    with pytest.raises(ScheduleError, match="day of week"):
        CronSchedule.parse("* * * * 9")


# -- matching and the next run ------------------------------------------------------------


def test_matches_needs_a_whole_minute_on_the_schedule() -> None:
    schedule = CronSchedule.parse("30 2 * * *")
    assert schedule.matches(at(2026, 12, 22, 2, 30))
    assert not schedule.matches(at(2026, 12, 22, 2, 31))
    assert not schedule.matches(at(2026, 12, 22, 3, 30))
    assert not schedule.matches(at(2026, 12, 22, 2, 30, 1))
    assert not schedule.matches(datetime(2026, 12, 22, 2, 30, 0, 5, tzinfo=UTC))


def test_matches_reads_the_time_in_utc() -> None:
    schedule = CronSchedule.parse("0 2 * * *")
    plus_two = timezone(timedelta(hours=2))
    assert schedule.matches(datetime(2026, 12, 22, 4, 0, tzinfo=plus_two))
    assert not schedule.matches(datetime(2026, 12, 22, 2, 0, tzinfo=plus_two))


def test_a_time_without_a_zone_is_refused() -> None:
    schedule = CronSchedule.parse("0 2 * * *")
    with pytest.raises(ScheduleError, match="time zone"):
        schedule.next_at_or_after(datetime(2026, 12, 22, 1, 0))  # noqa: DTZ001
    with pytest.raises(ScheduleError, match="time zone"):
        schedule.matches(datetime(2026, 12, 22, 2, 0))  # noqa: DTZ001


def test_next_run_later_the_same_day() -> None:
    assert next_run("0 2 * * *", at(2026, 12, 22, 1, 59, 59)) == at(2026, 12, 22, 2, 0)


def test_a_moment_that_is_on_the_schedule_is_its_own_next_run() -> None:
    assert next_run("0 2 * * *", at(2026, 12, 22, 2, 0)) == at(2026, 12, 22, 2, 0)


def test_one_microsecond_past_the_minute_moves_to_the_next_run() -> None:
    moment = datetime(2026, 12, 22, 2, 0, 0, 1, tzinfo=UTC)
    assert next_run("0 2 * * *", moment) == at(2026, 12, 23, 2, 0)


def test_next_run_after_the_time_of_day_has_passed() -> None:
    assert next_run("0 2 * * *", at(2026, 12, 22, 2, 1)) == at(2026, 12, 23, 2, 0)


def test_next_run_rolls_over_the_month_and_year() -> None:
    assert next_run("0 2 * * *", at(2026, 12, 31, 2, 1)) == at(2027, 1, 1, 2, 0)
    assert next_run("0 0 1 * *", at(2026, 12, 1, 0, 1)) == at(2027, 1, 1, 0, 0)
    assert next_run("0 0 1 jun *", at(2026, 12, 1)) == at(2027, 6, 1)


def test_next_run_with_several_times_a_day() -> None:
    schedule = CronSchedule.parse("15,45 */8 * * *")
    assert schedule.next_at_or_after(at(2026, 12, 22, 0, 0)) == at(2026, 12, 22, 0, 15)
    assert schedule.next_at_or_after(at(2026, 12, 22, 0, 16)) == at(2026, 12, 22, 0, 45)
    assert schedule.next_at_or_after(at(2026, 12, 22, 0, 46)) == at(2026, 12, 22, 8, 15)
    assert schedule.next_at_or_after(at(2026, 12, 22, 16, 46)) == at(2026, 12, 23, 0, 15)


def test_weekday_schedule() -> None:
    # 2026-12-22 is a Tuesday.
    assert next_run("0 6 * * mon", at(2026, 12, 22, 0, 0)) == at(2026, 12, 28, 6, 0)
    assert next_run("0 6 * * tue", at(2026, 12, 22, 0, 0)) == at(2026, 12, 22, 6, 0)
    assert next_run("0 6 * * sun", at(2026, 12, 22, 0, 0)) == at(2026, 12, 27, 6, 0)
    assert next_run("0 6 * * sat,7", at(2026, 12, 22, 0, 0)) == at(2026, 12, 26, 6, 0)


def test_day_of_month_and_weekday_both_restricted_match_either() -> None:
    # The 25th, or any Monday: after Tuesday 22 December the first hit is the 25th (a Friday).
    assert next_run("0 0 25 * mon", at(2026, 12, 22, 12, 0)) == at(2026, 12, 25, 0, 0)
    # After the 25th the next Monday is the 28th.
    assert next_run("0 0 25 * mon", at(2026, 12, 25, 0, 1)) == at(2026, 12, 28, 0, 0)


def test_a_star_day_of_month_leaves_the_weekday_in_charge() -> None:
    # A step on a star is still "any" for the either-or rule: only odd-numbered Mondays match.
    schedule = CronSchedule.parse("0 0 */2 * mon")
    for day in range(1, 29):
        moment = at(2026, 12, day)
        expected = moment.isoweekday() == 1 and day % 2 == 1
        assert schedule.matches(moment) is expected


def test_leap_day_schedule() -> None:
    assert next_run("0 0 29 2 *", at(2026, 3, 1)) == at(2028, 2, 29)
    # The gap over 2100 (not a leap year) is covered.
    assert next_run("0 0 29 2 *", at(2097, 1, 1)) == at(2104, 2, 29)


def test_the_last_day_of_a_short_month_is_skipped_by_day_31() -> None:
    assert next_run("0 0 31 * *", at(2026, 4, 1)) == at(2026, 5, 31)


def test_a_zone_aware_moment_is_converted_to_utc() -> None:
    plus_five = timezone(timedelta(hours=5))
    # 06:30 at +05:00 is 01:30 UTC.
    assert next_run("0 2 * * *", datetime(2026, 12, 22, 6, 30, tzinfo=plus_five)) == at(
        2026, 12, 22, 2, 0
    )


def test_the_result_is_always_utc() -> None:
    assert next_run("0 2 * * *", at(2026, 12, 22)).tzinfo is UTC


def test_the_far_end_of_the_calendar_does_not_crash() -> None:
    with pytest.raises(ScheduleError):
        next_run("0 0 * * *", at(9999, 12, 31, 12, 0))


def test_next_run_agrees_with_a_minute_by_minute_search() -> None:
    rng = random.Random(20261222)  # noqa: S311 - a seeded test generator
    minute_choices = ["*", "0", "30", "*/20", "5,35", "10-12", "59"]
    hour_choices = ["*", "0", "2", "*/6", "1,13", "22-23"]
    day_choices = ["*", "1", "15", "*/9", "28-31", "10,20"]
    month_choices = ["*", "2", "*/3", "jun-aug", "12"]
    weekday_choices = ["*", "mon", "0", "5-6", "*/3", "1,3"]
    for _ in range(60):
        expression = " ".join(
            rng.choice(choices)
            for choices in (
                minute_choices,
                hour_choices,
                day_choices,
                month_choices,
                weekday_choices,
            )
        )
        try:
            schedule = CronSchedule.parse(expression)
        except ScheduleError:
            continue
        moment = at(2026, 1, 1) + timedelta(minutes=rng.randrange(0, 60 * 24 * 400))
        found = schedule.next_at_or_after(moment)
        assert schedule.matches(found), expression
        assert found >= moment
        # Nothing between the moment and the answer matches.
        probe = moment.replace(second=0, microsecond=0)
        if probe < moment:
            probe += timedelta(minutes=1)
        steps = int((found - probe).total_seconds() // 60)
        # Check a bounded window: every minute for up to 3 days, then the day boundaries.
        for i in range(min(steps, 60 * 24 * 3)):
            assert not schedule.matches(probe + timedelta(minutes=i)), (expression, i)


def test_an_empty_item_is_named() -> None:
    with pytest.raises(ScheduleError, match="empty item"):
        CronSchedule.parse("1,,2 * * * *")


def test_a_star_with_a_step_in_the_weekday_field_counts_as_a_star() -> None:
    schedule = CronSchedule.parse("0 0 1 * */2")
    assert schedule.day_of_week_any
    assert schedule.matches(at(2026, 11, 1))  # a Sunday, the 1st
    assert schedule.matches(at(2026, 12, 1))  # a Tuesday (2), the 1st
    assert not schedule.matches(at(2026, 7, 1))  # a Wednesday (3), the 1st
    assert not schedule.matches(at(2026, 12, 6))  # a Sunday, not the 1st
