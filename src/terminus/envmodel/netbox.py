"""The NetBox source of the environment model: prefixes and VLANs placed by tags and tenants.

NetBox is the second source (docs/02-analysis-spec.md): the settings map always wins, and this
map is only asked about what the settings map leaves ``unknown``. A configurable rule list turns a
NetBox tag or tenant (by slug) into an environment.

What this module does and does not do:

* It reads only, and only two endpoints (prefixes and VLANs). It never builds a URL from anything
  the server sent, so a hostile or broken NetBox cannot steer a request elsewhere: paging is done
  with ``limit`` and ``offset`` that this module chooses. The transport that carries the request
  is a :class:`PageFetcher` passed in; the real one is ``terminus.envmodel.netbox_http``.
* It never guesses. A prefix or VLAN that matches no rule, or rules for two different
  environments, is *not placed*. A more specific prefix that is not placed hides a wider one that
  is, so an untagged DMZ ``/28`` inside a tagged production ``/24`` is ``unknown``, not ``prod``.
* A malformed object is skipped and reported, never half-read. A malformed page, a server that
  returns more than asked for, or more objects than ``max_objects`` stops the read with
  :class:`NetBoxError`: partial data is worse than none for an audit.

Everything NetBox sent that appears in a message is bounded and escaped.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol
from urllib.parse import urlsplit

from terminus.envmodel.prefix_index import (
    Address,
    Network,
    PrefixIndex,
    parse_address,
    parse_network,
)
from terminus.envmodel.settings_map import (
    UNKNOWN,
    UNRESOLVED,
    EnvironmentModelError,
    Resolution,
    Source,
)
from terminus.settings import NetBoxSettings, Settings

_SLUG = re.compile(r"[A-Za-z0-9_-]{1,100}")
_TOKEN_ENV = re.compile(r"TERMINUS_[A-Z0-9_]{1,56}")
_HOST = re.compile(r"[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")
_URL_PATH = re.compile(r"(/[A-Za-z0-9._~-]+)*")
_PREFIX = re.compile(r"[0-9A-Fa-f:.]{2,45}/[0-9]{1,3}")
_VLAN_MIN, _VLAN_MAX = 1, 4094
_KINDS = ("tag", "tenant")
_V4_MAPPED = ipaddress.IPv6Network("::ffff:0:0/96")
#: At most this many problems are kept in a report; the rest are only counted.
_MAX_PROBLEMS = 100


class NetBoxError(Exception):
    """NetBox could not be read, or answered with something that cannot be trusted.

    Messages never hold the token or text taken from the answer beyond a short escaped excerpt.
    """


class Endpoint(StrEnum):
    """The only two things Terminus reads from NetBox."""

    PREFIXES = "prefixes"  # /api/ipam/prefixes/
    VLANS = "vlans"  # /api/ipam/vlans/


class PageFetcher(Protocol):
    """Fetch one page of one endpoint and return the raw response body.

    The implementation decides the URL from the endpoint alone; it must send a GET and nothing
    else, and raise :class:`NetBoxError` on any failure.
    """

    def __call__(self, endpoint: Endpoint, limit: int, offset: int) -> bytes: ...


def _show(text: object) -> str:
    """Text from NetBox as it may appear in a message: bounded, quoted, escaped."""
    return repr(str(text)[:64])


@dataclass(frozen=True)
class NetBoxConfig:
    """The validated NetBox settings with the rules ready to use."""

    settings: NetBoxSettings
    rules: dict[tuple[str, str], str]  # (kind, slug) -> environment

    @property
    def enabled(self) -> bool:
        return self.settings.enabled


def check_netbox_url(url: str) -> str | None:
    """Why ``url`` cannot be a NetBox base address, or ``None`` if it can.

    It must be HTTPS with a plain host name or IP address (and optional port and path), no user
    name, password, query or fragment, and only printable ASCII.
    """
    if not url.isascii() or not url.isprintable() or " " in url or len(url) > 256:
        return "must be at most 256 printable ASCII characters with no spaces"
    parts = urlsplit(url)
    if parts.scheme != "https":
        return "must start with https:// (the token is never sent in clear text)"
    if parts.username is not None or parts.password is not None:
        return "must not contain a user name or password"
    if parts.query or parts.fragment or "?" in url or "#" in url:
        return "must not contain a query or a fragment"
    try:
        port = parts.port
    except ValueError:
        return "has an invalid port"
    if port == 0:
        return "has an invalid port"
    host = parts.hostname
    if not host:
        return "must name a host"
    if _HOST.fullmatch(host) is None:
        try:
            ipaddress.ip_address(host)
        except ValueError:
            return "has a host that is neither a plain host name nor an IP address"
    path = parts.path.rstrip("/")
    if _URL_PATH.fullmatch(path) is None or "/." in path:
        return "has a path with unusual characters"
    return None


def load_netbox_config(settings: Settings) -> NetBoxConfig:
    """Validate the NetBox settings and build the rule table.

    Raises :class:`EnvironmentModelError` listing every problem. The rules are checked even
    when NetBox is disabled; the address and token name are checked only when it is enabled.
    """
    netbox = settings.environments.netbox
    declared = set(settings.environments.names)
    problems: list[str] = []
    if netbox.enabled:
        reason = check_netbox_url(netbox.url)
        if reason is not None:
            problems.append(f"[environments.netbox] url {_show(netbox.url)} {reason}")
        if not netbox.rules:
            problems.append("[environments.netbox] is enabled but has no rules")
    if _TOKEN_ENV.fullmatch(netbox.token_env) is None:
        problems.append(
            f"[environments.netbox] token_env {_show(netbox.token_env)} must be the name of an "
            "environment variable that starts with TERMINUS_ (capitals, digits and _)"
        )
    if "\x00" in netbox.ca_file_path or len(netbox.ca_file_path) > 4096:
        problems.append("[environments.netbox] ca_file_path is not a usable path")
    if not 0 < netbox.timeout_seconds <= 120:  # false for nan, too
        problems.append("[environments.netbox] timeout_seconds must be above 0 and at most 120")
    for name, value, low, high in (
        ("page_size", netbox.page_size, 1, 1000),
        ("max_objects", netbox.max_objects, 1, 1_000_000),
        ("max_response_bytes", netbox.max_response_bytes, 1024, 67_108_864),
    ):
        if not low <= value <= high:
            problems.append(f"[environments.netbox] {name} must be between {low} and {high}")
    rules: dict[tuple[str, str], str] = {}
    for index, rule in enumerate(netbox.rules):
        label = f"[[environments.netbox.rules]] #{index}"
        ok = True
        if rule.kind not in _KINDS:
            problems.append(f"{label}: kind {_show(rule.kind)} must be 'tag' or 'tenant'")
            ok = False
        if _SLUG.fullmatch(rule.slug) is None:
            problems.append(f"{label}: slug {_show(rule.slug)} is not a NetBox slug")
            ok = False
        if rule.environment == UNKNOWN:
            problems.append(f"{label}: {UNKNOWN!r} is reserved and cannot be a rule target")
            ok = False
        elif rule.environment not in declared:
            problems.append(f"{label}: {_show(rule.environment)} is not in [environments] names")
            ok = False
        key = (rule.kind, rule.slug)
        if ok and key in rules:
            problems.append(f"{label}: {rule.kind} {_show(rule.slug)} is listed twice")
        elif ok:
            rules[key] = rule.environment
    if problems:
        raise EnvironmentModelError(tuple(problems))
    return NetBoxConfig(netbox, rules)


@dataclass(frozen=True)
class NetBoxReport:
    """What a NetBox read found, without any NetBox text beyond short escaped excerpts."""

    prefixes_read: int = 0
    prefixes_placed: int = 0
    vlans_read: int = 0
    vlans_placed: int = 0
    #: Objects skipped or left unplaced for a reason worth a person's attention.
    problems: tuple[str, ...] = ()
    #: How many problems there were beyond the ones listed.
    problems_not_listed: int = 0


@dataclass(frozen=True)
class _Placement:
    """Where one NetBox object landed: an environment, or why it was not placed."""

    environment: str | None  # None: not placed
    matched: str  # for example "tag production"; empty when not placed


class _Problems:
    def __init__(self) -> None:
        self.listed: list[str] = []
        self.extra = 0

    def add(self, text: str) -> None:
        if len(self.listed) < _MAX_PROBLEMS:
            self.listed.append(text)
        else:
            self.extra += 1


class NetBoxMap:
    """Prefixes and VLANs read from NetBox. Build it with :func:`build_netbox_map`."""

    def __init__(
        self,
        prefixes: PrefixIndex[_Placement],
        vlans: dict[int, _Placement],
        report: NetBoxReport,
    ) -> None:
        self._prefixes = prefixes
        self._vlans = vlans
        self.report = report

    def address(self, address: Address | str) -> Resolution:
        """The environment of an address: the most specific NetBox prefix containing it.

        If that prefix is not placed, the answer is unknown: a wider placed prefix does not apply.
        """
        return self._resolve(self._prefixes.containing_address(parse_address(address)))

    def network(self, network: Network | str) -> Resolution:
        """The environment of a network: the most specific NetBox prefix that contains it."""
        return self._resolve(self._prefixes.containing_network(parse_network(network)))

    def overlapping(self, network: Network | str) -> tuple[tuple[Network, str], ...]:
        """Every placed NetBox prefix that contains, equals or lies inside ``network``."""
        return tuple(
            (prefix, placement.environment)
            for prefix, placement in self._prefixes.overlapping(parse_network(network))
            if placement.environment is not None
        )

    def inside(self, network: Network | str) -> tuple[tuple[Network, str | None], ...]:
        """Every NetBox prefix that equals or lies inside ``network``, placed or not.

        The environment is ``None`` for a prefix that is not placed. Such a prefix still matters:
        it hides the wider placed prefix around it, so the addresses in it are unknown.
        """
        wanted = parse_network(network)
        return tuple(
            (prefix, placement.environment)
            for prefix, placement in self._prefixes.overlapping(wanted)
            if prefix.version == wanted.version and prefix.subnet_of(wanted)  # type: ignore[arg-type]
        )

    def vlan(self, vlan: int) -> Resolution:
        """The environment of a VLAN number, when every NetBox VLAN with it agrees.

        NetBox VLANs belong to sites and groups, which Terminus cannot tie to a device, so a
        number is placed only if every VLAN with that number is placed in the same environment.
        """
        placement = self._vlans.get(vlan)
        if placement is None or placement.environment is None:
            return UNRESOLVED
        return Resolution(placement.environment, Source.NETBOX, f"vlan {vlan} {placement.matched}")

    @staticmethod
    def _resolve(hit: tuple[Network, _Placement] | None) -> Resolution:
        if hit is None:
            return UNRESOLVED
        network, placement = hit
        if placement.environment is None:
            return UNRESOLVED
        return Resolution(
            placement.environment, Source.NETBOX, f"prefix {network} {placement.matched}"
        )


def _place(
    item: dict[str, object], rules: dict[tuple[str, str], str]
) -> tuple[_Placement | None, str]:
    """Match an object's tags and tenant against the rules.

    Returns the placement, or ``None`` and a reason if the object is malformed. A conflict is a
    placement of ``None`` with the reason in the matched text, reported by the caller.
    """
    tags = item.get("tags", [])
    if not isinstance(tags, list):
        return None, "tags is not a list"
    slugs: list[tuple[str, str]] = []
    for tag in tags:
        slug = tag.get("slug") if isinstance(tag, dict) else None
        if not isinstance(slug, str):
            return None, "a tag has no slug"
        slugs.append(("tag", slug))
    tenant = item.get("tenant")
    if tenant is not None:
        slug = tenant.get("slug") if isinstance(tenant, dict) else None
        if not isinstance(slug, str):
            return None, "the tenant has no slug"
        slugs.append(("tenant", slug))
    hits = sorted(
        {(kind, slug, rules[(kind, slug)]) for kind, slug in slugs if (kind, slug) in rules}
    )
    environments = {environment for _, _, environment in hits}
    if len(environments) == 1:
        return _Placement(next(iter(environments)), ", ".join(f"{k} {s}" for k, s, _ in hits)), ""
    if environments:
        return _Placement(None, ""), "its tags or tenant name " + " and ".join(sorted(environments))
    return _Placement(None, ""), ""


def _combine(placements: list[_Placement]) -> tuple[_Placement, bool]:
    """One placement for several objects that share a key; the flag says they disagreed."""
    first = placements[0]
    if all(p.environment == first.environment for p in placements):
        return first, False
    return _Placement(None, ""), True


def build_netbox_map(
    prefixes: Sequence[object], vlans: Sequence[object], rules: dict[tuple[str, str], str]
) -> NetBoxMap:
    """Place NetBox prefix and VLAN objects (as decoded from the API) with the rules."""
    problems = _Problems()
    by_prefix: dict[Network, list[_Placement]] = {}
    for index, item in enumerate(prefixes):
        network = _prefix_of(item, index, problems)
        if network is None or not isinstance(item, dict):
            continue
        placement, why = _place(item, rules)
        if placement is None:
            problems.add(f"prefix #{index} skipped: {why}")
            continue
        if why:
            problems.add(f"prefix {network} not placed: {why}")
        by_prefix.setdefault(network, []).append(placement)
    entries: list[tuple[Network, _Placement]] = []
    for network, found in by_prefix.items():
        combined, differed = _combine(found)
        if differed:
            problems.add(f"prefix {network} not placed: its copies in NetBox disagree")
        entries.append((network, combined))
    index_ = PrefixIndex(entries)

    by_vid: dict[int, list[_Placement]] = {}
    for index, item in enumerate(vlans):
        vid = item.get("vid") if isinstance(item, dict) else None
        if not isinstance(item, dict) or not isinstance(vid, int) or isinstance(vid, bool):
            problems.add(f"vlan #{index} skipped: no VLAN number")
            continue
        if not _VLAN_MIN <= vid <= _VLAN_MAX:
            problems.add(f"vlan #{index} skipped: number {vid} is outside {_VLAN_MIN}-{_VLAN_MAX}")
            continue
        placement, why = _place(item, rules)
        if placement is None:
            problems.add(f"vlan #{index} skipped: {why}")
            continue
        if why:
            problems.add(f"vlan {vid} not placed: {why}")
        by_vid.setdefault(vid, []).append(placement)
    vlan_map: dict[int, _Placement] = {}
    for vid, found in by_vid.items():
        combined, differed = _combine(found)
        if differed:
            problems.add(f"vlan {vid} not placed: the NetBox VLANs with this number disagree")
        vlan_map[vid] = combined

    report = NetBoxReport(
        prefixes_read=len(prefixes),
        prefixes_placed=sum(1 for _, p in index_.items if p.environment is not None),
        vlans_read=len(vlans),
        vlans_placed=sum(1 for p in vlan_map.values() if p.environment is not None),
        problems=tuple(problems.listed),
        problems_not_listed=problems.extra,
    )
    return NetBoxMap(index_, vlan_map, report)


def _prefix_of(item: object, index: int, problems: _Problems) -> Network | None:
    text = item.get("prefix") if isinstance(item, dict) else None
    if not isinstance(text, str) or _PREFIX.fullmatch(text) is None:
        problems.add(f"prefix #{index} skipped: not a network in CIDR form")
        return None
    try:
        network = ipaddress.ip_network(text, strict=True)
    except ValueError:
        problems.add(f"prefix #{index} skipped: {_show(text)} is not a network with no host bits")
        return None
    if network.prefixlen == 0:
        problems.add(f"prefix #{index} skipped: {network} would cover every address")
        return None
    if isinstance(network, ipaddress.IPv6Network) and network.subnet_of(_V4_MAPPED):
        problems.add(f"prefix #{index} skipped: {network} is an IPv4-mapped prefix")
        return None
    return network


def _read_pages(fetch: PageFetcher, endpoint: Endpoint, config: NetBoxConfig) -> list[object]:
    """Every object of one endpoint, paged with limits and offsets this module chooses."""
    settings = config.settings
    objects: list[object] = []
    while True:
        offset = len(objects)
        body = fetch(endpoint, settings.page_size, offset)
        if len(body) > settings.max_response_bytes:
            raise NetBoxError(f"NetBox {endpoint} response is larger than max_response_bytes")
        count, results = _decode_page(body, endpoint)
        if count > settings.max_objects:
            raise NetBoxError(
                f"NetBox has more than max_objects ({settings.max_objects}) {endpoint}"
            )
        if len(results) > settings.page_size:
            raise NetBoxError(f"NetBox sent more {endpoint} than the page size asked for")
        objects.extend(results)
        if len(objects) > settings.max_objects:
            raise NetBoxError(
                f"NetBox sent more than max_objects ({settings.max_objects}) {endpoint}"
            )
        if len(objects) >= count:
            return objects
        if not results:
            raise NetBoxError(f"NetBox ended the {endpoint} list early")


def _decode_page(body: bytes, endpoint: Endpoint) -> tuple[int, list[object]]:
    try:
        page = json.loads(body)
    except (ValueError, RecursionError):
        raise NetBoxError(f"NetBox {endpoint} response is not valid JSON") from None
    count = page.get("count") if isinstance(page, dict) else None
    results = page.get("results") if isinstance(page, dict) else None
    if not isinstance(count, int) or isinstance(count, bool) or count < 0:
        raise NetBoxError(f"NetBox {endpoint} response has no usable count")
    if not isinstance(results, list):
        raise NetBoxError(f"NetBox {endpoint} response has no results list")
    return count, results


def read_netbox(config: NetBoxConfig, fetch: PageFetcher) -> NetBoxMap:
    """Read every NetBox prefix and VLAN through ``fetch`` and place them with the rules.

    Raises :class:`NetBoxError` when NetBox cannot be read or answers with something unusable.
    The caller decides whether that stops a run; the settings map still answers without NetBox.
    """
    if not config.enabled:
        raise NetBoxError("NetBox is not enabled in the settings")
    prefixes = _read_pages(fetch, Endpoint.PREFIXES, config)
    vlans = _read_pages(fetch, Endpoint.VLANS, config)
    return build_netbox_map(prefixes, vlans, config.rules)
