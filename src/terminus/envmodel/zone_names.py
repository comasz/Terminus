"""Zone-name inference: the third and weakest source of the environment model.

A firewall zone nobody mapped by hand and NetBox cannot see may still be called ``PROD-DMZ`` or
``dev2``. Operators say which words mean which environment (``[[environments.zone_patterns]]``)
and this module reads a zone name as words and looks for them. It never guesses beyond that:

* A name is cut into words of ASCII letters or of digits; anything else (``-``, ``_``, space,
  ``/``, ``.``, any non-ASCII character) separates words. ``PROD-DMZ`` is ``prod dmz``, ``dev2``
  is ``dev 2``, and ``preproduction`` is one word that matches neither ``pre`` nor ``prod``.
* A pattern is read the same way and matches when its words appear in the name's words, in
  order and next to each other. Case is ignored.
* When one match lies inside a longer one (``prod`` inside ``pre-prod``), the longer, more
  specific pattern wins and the shorter one is set aside.
* If what is left names two environments, the zone is not placed and the conflict is reported.
  Guessing which word wins would hide a naming mistake, which is what this audit looks for.
* A name longer than :data:`MAX_ZONE_NAME` characters is not inferred from at all.

The same word sequence listed for two environments is refused at start-up, with every other
problem, in the same way as the settings map. Nothing here touches a device or the network.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from terminus.envmodel.settings_map import (
    UNKNOWN,
    UNRESOLVED,
    EnvironmentModelError,
    Resolution,
    Source,
)
from terminus.settings import Settings

#: Zone names longer than this are not read (real names are far shorter).
MAX_ZONE_NAME = 256
#: The longest pattern text and the most words in one pattern.
MAX_PATTERN_LENGTH = 64
MAX_PATTERN_WORDS = 4

_WORDS = re.compile(r"[A-Za-z]+|[0-9]+")
_PRINTABLE = re.compile(r"[\x20-\x7e]+")


def words(text: str) -> tuple[str, ...]:
    """The lower-case words of a name: runs of ASCII letters, and runs of digits."""
    return tuple(word.lower() for word in _WORDS.findall(text))


def _show(text: str) -> str:
    return repr(text[:64])


def _contains(haystack: tuple[str, ...], needle: tuple[str, ...]) -> bool:
    """Whether ``needle`` appears in ``haystack`` as consecutive words."""
    size = len(needle)
    return any(
        haystack[start : start + size] == needle for start in range(len(haystack) - size + 1)
    )


@dataclass(frozen=True)
class ZoneInference:
    """What the names say about one zone.

    ``resolution`` places the zone, or is unresolved. When ``conflicting`` is not empty the
    name matched patterns of those environments, so the zone is not placed and the clash
    should be reported.
    """

    resolution: Resolution
    conflicting: tuple[str, ...] = ()


#: Nothing in the name matched.
NO_MATCH = ZoneInference(UNRESOLVED)


@dataclass(frozen=True)
class _Pattern:
    words: tuple[str, ...]
    text: str  # as the operator wrote it
    environment: str


class ZoneNamePatterns:
    """The validated patterns. Build them with :func:`load_zone_patterns`."""

    def __init__(self, patterns: tuple[_Pattern, ...]) -> None:
        self._patterns = patterns

    def __len__(self) -> int:
        return len(self._patterns)

    def infer(self, zone: str) -> ZoneInference:
        """The environment a zone's name points to, if exactly one."""
        if len(zone) > MAX_ZONE_NAME:
            return NO_MATCH
        name = words(zone)
        hits = [pattern for pattern in self._patterns if _contains(name, pattern.words)]
        # A match inside a longer match is the less specific reading of the same words.
        hits = [
            hit
            for hit in hits
            if not any(
                len(other.words) > len(hit.words) and _contains(other.words, hit.words)
                for other in hits
            )
        ]
        environments = sorted({hit.environment for hit in hits})
        if not environments:
            return NO_MATCH
        if len(environments) > 1:
            return ZoneInference(UNRESOLVED, tuple(environments))
        best = max(hits, key=lambda hit: (len(hit.words), hit.text))
        return ZoneInference(
            Resolution(environments[0], Source.ZONE_NAME, f"zone name pattern {_show(best.text)}")
        )

    def zone(self, zone: str) -> Resolution:
        """The environment of a zone by its name; unresolved when none or several match."""
        return self.infer(zone).resolution


def load_zone_patterns(settings: Settings) -> ZoneNamePatterns:
    """Validate ``[[environments.zone_patterns]]`` and build the patterns.

    Raises :class:`EnvironmentModelError` listing every problem.
    """
    env = settings.environments
    declared = set(env.names) - {UNKNOWN}
    problems: list[str] = []
    patterns: list[_Pattern] = []
    owner: dict[tuple[str, ...], str] = {}
    seen_environments: set[str] = set()
    for index, entry in enumerate(env.zone_patterns):
        label = f"[[environments.zone_patterns]] #{index}"
        if entry.environment == UNKNOWN:
            problems.append(f"{label}: {UNKNOWN!r} is reserved and cannot be a mapping target")
        elif entry.environment not in declared:
            problems.append(f"{label}: {_show(entry.environment)} is not in [environments] names")
        elif entry.environment in seen_environments:
            problems.append(f"{label}: {entry.environment} is listed twice; join the patterns")
        seen_environments.add(entry.environment)
        if not entry.patterns:
            problems.append(f"{label}: at least one pattern is required")
        for text in entry.patterns:
            parsed = _check_pattern(text, label, problems)
            if parsed is None:
                continue
            other = owner.get(parsed)
            if other is None:
                owner[parsed] = entry.environment
                patterns.append(_Pattern(parsed, text, entry.environment))
            elif other == entry.environment:
                problems.append(f"{label}: pattern {_show(text)} is listed twice")
            else:
                problems.append(
                    f"{label}: pattern {_show(text)} is already listed for {other}, "
                    f"so it cannot also place {entry.environment}"
                )
    if problems:
        raise EnvironmentModelError(tuple(problems))
    return ZoneNamePatterns(tuple(patterns))


def _check_pattern(text: str, label: str, problems: list[str]) -> tuple[str, ...] | None:
    if len(text) > MAX_PATTERN_LENGTH or _PRINTABLE.fullmatch(text) is None:
        problems.append(
            f"{label}: pattern {_show(text)} must be 1-{MAX_PATTERN_LENGTH} printable ASCII "
            "characters"
        )
        return None
    parsed = words(text)
    if not parsed:
        problems.append(f"{label}: pattern {_show(text)} has no letters or digits")
        return None
    if len(parsed) > MAX_PATTERN_WORDS:
        problems.append(f"{label}: pattern {_show(text)} has more than {MAX_PATTERN_WORDS} words")
        return None
    return parsed
