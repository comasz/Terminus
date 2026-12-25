# ruff: noqa: S311  (seeded generators for repeatable checks, not for security)
import dataclasses
import random
import time
from pathlib import Path

import pytest

from terminus.envmodel.settings_map import UNKNOWN, UNRESOLVED, EnvironmentModelError, Source
from terminus.envmodel.zone_names import (
    MAX_PATTERN_LENGTH,
    MAX_PATTERN_WORDS,
    MAX_ZONE_NAME,
    NO_MATCH,
    ZoneNamePatterns,
    load_zone_patterns,
    words,
)
from terminus.settings import EnvironmentSettings, Settings, ZonePatterns, load_settings

EXAMPLE = Path(__file__).parent.parent / "settings.example.toml"


def settings_with(*entries: ZonePatterns, names: tuple[str, ...] | None = None) -> Settings:
    changes: dict[str, object] = {"zone_patterns": entries}
    if names is not None:
        changes["names"] = names
    return Settings(environments=dataclasses.replace(EnvironmentSettings(), **changes))  # type: ignore[arg-type]


def build(*entries: ZonePatterns) -> ZoneNamePatterns:
    return load_zone_patterns(settings_with(*entries))


def problems_of(*entries: ZonePatterns, names: tuple[str, ...] | None = None) -> tuple[str, ...]:
    with pytest.raises(EnvironmentModelError) as info:
        load_zone_patterns(settings_with(*entries, names=names))
    return info.value.problems


STANDARD = (
    ZonePatterns("prod", ("PROD", "PRD")),
    ZonePatterns("staging", ("STAGING", "UAT", "pre-prod")),
    ZonePatterns("dev", ("DEV",)),
)


# --- reading names as words ---


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("PROD-DMZ", ("prod", "dmz")),
        ("dev2", ("dev", "2")),
        ("Dev_Lab.7", ("dev", "lab", "7")),
        ("a b/c", ("a", "b", "c")),
        ("preproduction", ("preproduction",)),
        ("", ()),
        ("---", ()),
        ("ПРОД", ()),  # non-ASCII letters are separators, never lower-cased lookalikes
        ("PRÓD", ("pr", "d")),
        ("K", ()),  # the Kelvin sign is not the letter K
        ("p\u0000rod", ("p", "rod")),
        ("x y", ("x", "y")),
        ("٣", ()),  # a non-ASCII digit
    ],
)
def test_words(text: str, expected: tuple[str, ...]) -> None:
    assert words(text) == expected


# --- matching ---


@pytest.mark.parametrize(
    ("zone", "environment"),
    [
        ("PROD", "prod"),
        ("prod", "prod"),
        ("Prod-DMZ", "prod"),
        ("dmz_prod", "prod"),
        ("prod1", "prod"),
        ("PRD", "prod"),
        ("trust.prd.a", "prod"),
        ("UAT-ZONE", "staging"),
        ("dev", "dev"),
        ("DEV2", "dev"),
        ("lab dev", "dev"),
    ],
)
def test_whole_words_place_a_zone(zone: str, environment: str) -> None:
    result = build(*STANDARD).infer(zone)
    assert result.resolution.environment == environment
    assert result.resolution.source is Source.ZONE_NAME
    assert result.conflicting == ()


@pytest.mark.parametrize(
    "zone",
    [
        "",
        "DMZ",
        "preproduction",  # one word that merely contains prod
        "product",
        "produce",
        "device",
        "devops",
        "UATX",
    ],
)
def test_part_of_a_word_does_not_place_a_zone(zone: str) -> None:
    result = build(*STANDARD).infer(zone)
    assert result == NO_MATCH
    assert result.resolution == UNRESOLVED


def test_the_match_says_which_pattern_placed_it() -> None:
    result = build(*STANDARD).infer("trust-uat")
    assert result.resolution.matched == "zone name pattern 'UAT'"


def test_a_longer_pattern_beats_one_inside_it() -> None:
    patterns = build(*STANDARD)
    placed = patterns.infer("PRE-PROD")
    assert placed.resolution.environment == "staging"
    assert placed.resolution.matched == "zone name pattern 'pre-prod'"
    assert placed.conflicting == ()
    # Separators are not part of a pattern: any of them reads the same.
    for zone in ("pre prod", "pre_prod", "PRE.PROD", "x/pre--prod/y"):
        assert patterns.infer(zone).resolution.environment == "staging"
    # Words that are not next to each other do not make the longer pattern.
    assert patterns.infer("pre-dmz-prod").resolution.environment == "prod"
    assert patterns.infer("prod-pre").resolution.environment == "prod"


def test_two_environments_in_one_name_are_a_conflict_not_a_guess() -> None:
    result = build(*STANDARD).infer("PROD-DEV")
    assert result.resolution == UNRESOLVED
    assert result.conflicting == ("dev", "prod")
    assert build(*STANDARD).zone("PROD-DEV") == UNRESOLVED


def test_a_conflict_survives_a_longer_match_of_a_third_pattern() -> None:
    patterns = build(*STANDARD)
    result = patterns.infer("dev-pre-prod")
    assert result.conflicting == ("dev", "staging")


def test_a_longer_match_of_the_same_environment_is_not_a_conflict() -> None:
    patterns = build(ZonePatterns("prod", ("prod", "prod dmz")))
    result = patterns.infer("prod-dmz")
    assert result.resolution.environment == "prod"
    assert result.resolution.matched == "zone name pattern 'prod dmz'"


def test_a_digit_pattern_matches_a_digit_word() -> None:
    patterns = build(ZonePatterns("dev", ("dc 9",)), ZonePatterns("prod", ("dc1",)))
    assert patterns.zone("dc9").environment == "dev"
    assert patterns.zone("DC-1").environment == "prod"
    assert patterns.zone("dc10") == UNRESOLVED  # the word 10 is not the word 1
    assert patterns.zone("dc19") == UNRESOLVED


def test_no_patterns_place_nothing() -> None:
    patterns = build()
    assert len(patterns) == 0
    assert patterns.infer("PROD") == NO_MATCH


def test_a_very_long_name_is_not_read() -> None:
    patterns = build(*STANDARD)
    assert patterns.infer("prod" + "-x" * MAX_ZONE_NAME) == NO_MATCH
    assert patterns.infer("prod" + " " * (MAX_ZONE_NAME - 4)).resolution.environment == "prod"
    assert patterns.infer("prod" + " " * (MAX_ZONE_NAME - 3)) == NO_MATCH


def test_a_hostile_name_is_read_in_bounded_time() -> None:
    patterns = build(*STANDARD, ZonePatterns("shared", ("a a a a",)))
    started = time.monotonic()
    for _ in range(200):
        patterns.infer("a-" * (MAX_ZONE_NAME // 2))
        patterns.infer("a" * MAX_ZONE_NAME)
    assert time.monotonic() - started < 5


def test_matching_does_not_depend_on_pattern_order() -> None:
    entries = list(STANDARD)
    names = ["PROD", "pre-prod", "prod-dev", "dev", "x", "UAT.dev", "prd-1", "stage"]
    expected = {name: build(*entries).infer(name) for name in names}
    rng = random.Random(7)
    for _ in range(20):
        rng.shuffle(entries)
        shuffled = [
            ZonePatterns(e.environment, tuple(rng.sample(e.patterns, len(e.patterns))))
            for e in entries
        ]
        for name in names:
            got = build(*shuffled).infer(name)
            assert (got.resolution.environment, got.conflicting) == (
                expected[name].resolution.environment,
                expected[name].conflicting,
            )


def _reference(name: str, table: dict[str, list[str]]) -> tuple[str, tuple[str, ...]]:
    """A slow, independent reading of the rules, for comparison."""
    tokens = words(name)
    found: list[tuple[tuple[str, ...], str]] = []
    for environment, texts in table.items():
        for text in texts:
            pattern = words(text)
            for start in range(len(tokens) - len(pattern) + 1):
                if tokens[start : start + len(pattern)] == pattern:
                    found.append((pattern, environment))
                    break
    kept = []
    for pattern, environment in found:
        shadowed = False
        for other, _ in found:
            if len(other) > len(pattern):
                for start in range(len(other) - len(pattern) + 1):
                    if other[start : start + len(pattern)] == pattern:
                        shadowed = True
        if not shadowed:
            kept.append(environment)
    kinds = sorted(set(kept))
    if len(kinds) == 1:
        return kinds[0], ()
    return UNKNOWN, tuple(kinds)


def test_matching_agrees_with_a_slow_reading_on_random_names() -> None:
    table = {
        "prod": ["prod", "prd", "core prod", "a b c"],
        "dev": ["dev", "lab", "dev 2"],
        "staging": ["pre prod", "uat", "b"],
    }
    patterns = build(*(ZonePatterns(env, tuple(texts)) for env, texts in table.items()))
    rng = random.Random(2024)
    atoms = [
        "prod",
        "prd",
        "core",
        "pre",
        "dev",
        "lab",
        "2",
        "uat",
        "a",
        "b",
        "c",
        "x",
        "DEV",
        "Prod",
    ]
    seps = ["-", "_", " ", ".", "/", "--"]
    for _ in range(3000):
        count = rng.randint(0, 6)
        name = ""
        for index in range(count):
            name += rng.choice(atoms) + (rng.choice(seps) if index < count - 1 else "")
        environment, conflicts = _reference(name, table)
        got = patterns.infer(name)
        assert (got.resolution.environment, got.conflicting) == (environment, conflicts), name


# --- loading and validation ---


def test_the_example_file_sets_no_patterns() -> None:
    assert len(load_zone_patterns(load_settings(EXAMPLE))) == 0


def test_the_defaults_set_no_patterns() -> None:
    assert len(load_zone_patterns(Settings())) == 0


def test_patterns_keep_the_operators_text_for_evidence() -> None:
    assert build(ZonePatterns("prod", ("Pre_Prod ",))).infer("pre prod").resolution.matched == (
        "zone name pattern 'Pre_Prod '"
    )


def test_every_problem_is_reported_together() -> None:
    problems = problems_of(
        ZonePatterns("nope", ("x",)),
        ZonePatterns(UNKNOWN, ("y",)),
        ZonePatterns("prod", ()),
        ZonePatterns("dev", ("---", "a b c d e", "ok", "OK", "dev\n")),
    )
    text = "\n".join(problems)
    assert len(problems) == 7
    assert "#0: 'nope' is not in [environments] names" in text
    assert "#1: 'unknown' is reserved" in text
    assert "#2: at least one pattern is required" in text
    assert "#3: pattern '---' has no letters or digits" in text
    assert f"#3: pattern 'a b c d e' has more than {MAX_PATTERN_WORDS} words" in text
    assert "#3: pattern 'OK' is listed twice" in text
    assert "#3: pattern 'dev\\n' must be 1-64 printable ASCII characters" in text


def test_a_pattern_for_two_environments_is_refused() -> None:
    problems = problems_of(
        ZonePatterns("prod", ("core-dmz",)), ZonePatterns("dev", ("Core DMZ", "ok"))
    )
    assert problems == (
        "[[environments.zone_patterns]] #1: pattern 'Core DMZ' is already listed for prod, "
        "so it cannot also place dev",
    )


def test_an_environment_listed_in_two_tables_is_refused() -> None:
    problems = problems_of(ZonePatterns("prod", ("a",)), ZonePatterns("prod", ("b",)))
    assert problems == (
        "[[environments.zone_patterns]] #1: prod is listed twice; join the patterns",
    )


def test_an_environment_removed_from_names_is_refused() -> None:
    problems = problems_of(ZonePatterns("prod", ("a",)), names=("dev",))
    assert problems == ("[[environments.zone_patterns]] #0: 'prod' is not in [environments] names",)


@pytest.mark.parametrize("text", ["", "x" * (MAX_PATTERN_LENGTH + 1), "tab\tx", "é", "a\x7f", "a​b"])
def test_unusable_pattern_text_is_refused(text: str) -> None:
    (problem,) = problems_of(ZonePatterns("dev", (text,)))
    assert "must be 1-64 printable ASCII characters" in problem


def test_a_pattern_of_the_longest_allowed_size_works() -> None:
    text = "a-b-c-d" + "-" * (MAX_PATTERN_LENGTH - 7)
    assert len(text) == MAX_PATTERN_LENGTH
    assert build(ZonePatterns("dev", (text,))).zone("x a b c d y").environment == "dev"


def test_problem_text_is_escaped_and_cut_short() -> None:
    (problem,) = problems_of(ZonePatterns("dev\x1b[31m" + "z" * 200, ("a",)))
    assert "\x1b" not in problem
    assert len(problem) < 200


def test_patterns_load_from_a_settings_file(tmp_path: Path) -> None:
    path = tmp_path / "s.toml"
    path.write_text(
        """
[[environments.zone_patterns]]
environment = "prod"
patterns = ["PROD"]

[[environments.zone_patterns]]
environment = "staging"
patterns = ["pre-prod"]
""",
        encoding="utf-8",
    )
    patterns = load_zone_patterns(load_settings(path))
    assert patterns.zone("PRE_PROD").environment == "staging"
    assert patterns.zone("PROD").environment == "prod"


def test_the_evidence_names_the_longest_match_and_does_not_depend_on_order() -> None:
    for patterns in (("prod", "core dmz", "prd"), ("prd", "core dmz", "prod")):
        built = build(ZonePatterns("prod", patterns))
        assert built.infer("prod core-dmz").resolution.matched == "zone name pattern 'core dmz'"
        assert built.infer("prod-prd").resolution.matched == "zone name pattern 'prod'"
