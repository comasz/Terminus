"""The environment model: the three sources combined, in their order of precedence.

1. the settings map always wins;
2. NetBox answers what the map does not cover (addresses, networks and VLANs);
3. zone-name patterns answer what neither covers (zones only).

Each question has one answer, a :class:`Resolution` that names the source and the entry that
placed it, so a finding can show its evidence. Anything no source places is the reserved
environment ``unknown``, and the model lists such segments for the "segment in no environment"
finding instead of guessing.

A source that cannot be used degrades to the weaker ones with a note, never silently and never
into a guess: if NetBox is enabled but cannot be read, the model is built without it and says
so in :attr:`EnvironmentModel.notes`. Settings that are wrong stop start-up instead, with every
problem from every source reported together. Nothing here touches a device; the only network
access is the NetBox read, which is :mod:`terminus.envmodel.netbox_http`.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass

from terminus.envmodel.netbox import (
    NetBoxError,
    NetBoxMap,
    PageFetcher,
    load_netbox_config,
    read_netbox,
)
from terminus.envmodel.netbox_http import make_page_fetcher
from terminus.envmodel.prefix_index import Address, Network, network_key, parse_network
from terminus.envmodel.settings_map import (
    UNKNOWN,
    EnvironmentModelError,
    PairDecision,
    Resolution,
    SettingsMap,
    Source,
    load_settings_map,
)
from terminus.envmodel.zone_names import ZoneNamePatterns, load_zone_patterns
from terminus.settings import Settings


@dataclass(frozen=True)
class Overlap:
    """One placed network that overlaps a queried network, with who placed it."""

    network: Network
    environment: str
    source: Source


class EnvironmentModel:
    """Answers "which environment?" for addresses, networks, VLANs, zones and devices.

    Build it with :func:`build_environment_model`.
    """

    def __init__(
        self,
        settings_map: SettingsMap,
        zone_patterns: ZoneNamePatterns,
        netbox: NetBoxMap | None = None,
        notes: tuple[str, ...] = (),
    ) -> None:
        self._map = settings_map
        self._zones = zone_patterns
        self._netbox = netbox
        #: Reasons a source is not in use, for the run's report.
        self.notes = notes

    @property
    def environments(self) -> tuple[str, ...]:
        """The declared environment names (``unknown`` is not among them)."""
        return self._map.environments

    @property
    def netbox(self) -> NetBoxMap | None:
        """The NetBox source, or ``None`` when it is off or could not be read (see notes)."""
        return self._netbox

    def address(self, address: Address | str) -> Resolution:
        """The environment of one address: the settings map, then NetBox."""
        answer = self._map.address(address)
        if answer.source is Source.NONE and self._netbox is not None:
            return self._netbox.address(address)
        return answer

    def network(self, network: Network | str) -> Resolution:
        """The environment of a network: the settings map, then NetBox."""
        answer = self._map.network(network)
        if answer.source is Source.NONE and self._netbox is not None:
            return self._netbox.network(network)
        return answer

    def overlapping(self, network: Network | str) -> tuple[Overlap, ...]:
        """Every placed network that contains, equals or lies inside ``network``.

        This is how a wide rule is seen to span environments. A NetBox prefix that lies inside
        a settings subnet is left out, because the settings map wins there; one that contains
        it is kept, because it still places the rest of its range.
        """
        wanted = parse_network(network)
        mapped = self._map.overlapping(wanted)
        found = [Overlap(prefix, env, Source.SETTINGS) for prefix, env in mapped]
        if self._netbox is not None:
            for prefix, env in self._netbox.overlapping(wanted):
                if not any(
                    prefix.version == own.version and prefix.subnet_of(own)  # type: ignore[arg-type]
                    for own, _ in mapped
                ):
                    found.append(Overlap(prefix, env, Source.NETBOX))
        return tuple(sorted(found, key=lambda item: network_key(item.network)))

    def sole_environment(self, network: Network | str) -> str | None:
        """The one environment every address of ``network`` is in, or ``None`` if not certain.

        ``None`` means the network is not inside a placed network, or a part of it is placed
        in another environment, or a part of it is a NetBox prefix that is not placed (its
        addresses are unknown). A network that is only the sum of smaller mapped networks of one
        environment is also ``None``: the answer errs towards "not certain", never towards a
        single environment the sources do not support.
        """
        wanted = parse_network(network)
        environment = self.network(wanted).environment
        if environment == UNKNOWN:
            return None
        mapped = self._map.overlapping(wanted)
        if any(
            env != environment
            for prefix, env in mapped
            if prefix.version == wanted.version and prefix.subnet_of(wanted)  # type: ignore[arg-type]
        ):
            return None
        if self._netbox is not None:
            for prefix, env in self._netbox.inside(wanted):
                if any(
                    prefix.version == own.version and prefix.subnet_of(own)  # type: ignore[arg-type]
                    for own, _ in mapped
                ):
                    continue  # the settings map answers for these addresses
                if env != environment:
                    return None
        return environment

    def vlan(self, device: str, vlan: int) -> Resolution:
        """The environment of a VLAN on a device: the settings map, then NetBox."""
        answer = self._map.vlan(device, vlan)
        if answer.source is Source.NONE and self._netbox is not None:
            return self._netbox.vlan(vlan)
        return answer

    def zone(self, device: str, zone: str) -> Resolution:
        """The environment of a firewall zone: the settings map, then the zone's name.

        A name that points to two environments places nothing; :meth:`zone_conflicts` says so.
        """
        answer = self._map.zone(device, zone)
        if answer.source is Source.NONE:
            return self._zones.zone(zone)
        return answer

    def zone_conflicts(self, device: str, zone: str) -> tuple[str, ...]:
        """The environments a zone's name points to when it points to more than one.

        Empty when the settings map placed the zone (the name is then not consulted) or when
        the name is not in conflict.
        """
        if self._map.zone(device, zone).source is not Source.NONE:
            return ()
        return self._zones.infer(zone).conflicting

    def device(self, device: str) -> Resolution:
        """The environment a whole device is assigned to in the settings map.

        A device assignment is not applied to the zones on it: one firewall carries zones of
        several environments, and only a zone's own mapping or name may place it.
        """
        return self._map.device(device)

    def pair(self, source: str, destination: str) -> PairDecision:
        """Whether traffic from one environment to another is allowed by the settings."""
        return self._map.pair(source, destination)

    # -- gaps: what no source placed, for the "segment in no environment" finding ----------

    def unplaced_networks(self, networks: Iterable[Network | str]) -> tuple[Network, ...]:
        """The given networks that no source places, each once, in a fixed order."""
        parsed = {parse_network(item) for item in networks}
        return tuple(
            sorted(
                (net for net in parsed if self.network(net).environment == UNKNOWN),
                key=network_key,
            )
        )

    def unplaced_vlans(self, vlans: Iterable[tuple[str, int]]) -> tuple[tuple[str, int], ...]:
        """The (device, VLAN) pairs that no source places, each once, in a fixed order."""
        seen: dict[tuple[str, int], tuple[str, int]] = {}
        for device, number in vlans:
            seen.setdefault((device.casefold(), number), (device, number))
        return tuple(
            seen[key]
            for key in sorted(seen)
            if self.vlan(seen[key][0], seen[key][1]).environment == UNKNOWN
        )

    def unplaced_zones(self, zones: Iterable[tuple[str, str]]) -> tuple[tuple[str, str], ...]:
        """The (device, zone) pairs that no source places, each once, in a fixed order.

        Names are compared without regard to case; the first spelling given is kept.
        """
        seen: dict[tuple[str, str], tuple[str, str]] = {}
        for device, zone in zones:
            seen.setdefault((device.casefold(), zone.casefold()), (device, zone))
        return tuple(
            seen[key]
            for key in sorted(seen)
            if self.zone(seen[key][0], seen[key][1]).environment == UNKNOWN
        )


def build_environment_model(
    settings: Settings,
    *,
    environ: Mapping[str, str] | None = None,
    fetcher: PageFetcher | None = None,
) -> EnvironmentModel:
    """Validate the environment settings and build the model, reading NetBox once if enabled.

    Raises :class:`EnvironmentModelError` listing every problem in the map, the NetBox
    settings and the zone patterns together. A NetBox that is enabled but cannot be read is
    not an error: the model is built without it and ``notes`` says why. ``fetcher`` replaces
    the HTTPS fetcher (tests use it); ``environ`` is where the NetBox token is read from.
    """
    problems: list[str] = []
    settings_map = _collect(lambda: load_settings_map(settings), problems)
    config = _collect(lambda: load_netbox_config(settings), problems)
    patterns = _collect(lambda: load_zone_patterns(settings), problems)
    if settings_map is None or config is None or patterns is None:
        raise EnvironmentModelError(tuple(problems))

    netbox: NetBoxMap | None = None
    notes: list[str] = []
    if config.enabled:
        try:
            use = fetcher if fetcher is not None else make_page_fetcher(config, environ)
            netbox = read_netbox(config, use)
        except NetBoxError as error:
            notes.append(f"NetBox is not used: {error}")
    return EnvironmentModel(settings_map, patterns, netbox, tuple(notes))


def _collect[T](build: Callable[[], T], problems: list[str]) -> T | None:
    try:
        return build()
    except EnvironmentModelError as error:
        problems.extend(error.problems)
        return None
