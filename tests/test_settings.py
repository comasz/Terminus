from pathlib import Path

import pytest

from terminus.settings import (
    DeviceMapping,
    DeviceSettings,
    NetBoxRule,
    PairRule,
    Settings,
    SettingsError,
    SubnetMapping,
    VlanMapping,
    ZoneMapping,
    ZonePatterns,
    load_settings,
)

EXAMPLE = Path(__file__).parent.parent / "settings.example.toml"


def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "settings.toml"
    path.write_text(text)
    return path


def test_no_file_gives_defaults() -> None:
    assert load_settings() == Settings()


def test_example_file_matches_defaults() -> None:
    assert load_settings(EXAMPLE) == Settings()


def test_partial_override_keeps_other_defaults(tmp_path: Path) -> None:
    s = load_settings(write(tmp_path, "[retention]\nflow_days = 7\n"))
    assert s.retention.flow_days == 7
    assert s.retention.snapshot_days == 365


def test_lists_and_tables(tmp_path: Path) -> None:
    text = "[analysis]\nhigh_risk_ports = [23]\n[analysis.severity_weights]\nlow = 2\n"
    s = load_settings(write(tmp_path, text))
    assert s.analysis.high_risk_ports == (23,)
    assert s.analysis.severity_weights == {"low": 2}


def test_redaction_defaults_fail_closed_and_can_be_tightened(tmp_path: Path) -> None:
    assert Settings().redaction.on_unparsable == "drop"
    s = load_settings(write(tmp_path, '[redaction]\non_unparsable = "refuse"\n'))
    assert s.redaction.on_unparsable == "refuse"
    assert s.redaction.max_line_length == 8192


def test_snapshot_directory_defaults_under_the_ignored_data_dir(tmp_path: Path) -> None:
    assert Settings().collection.snapshot_dir == "data/snapshots"
    s = load_settings(write(tmp_path, '[collection]\nsnapshot_dir = "var/snaps"\n'))
    assert s.collection.snapshot_dir == "var/snaps"


def test_int_accepted_for_float(tmp_path: Path) -> None:
    s = load_settings(write(tmp_path, "[collection]\nmin_seconds_between_commands = 2\n"))
    assert s.collection.min_seconds_between_commands == 2.0


@pytest.mark.parametrize(
    "text",
    [
        "bogus = 1\n",
        "[collection]\nbogus = 1\n",
        '[retention]\nflow_days = "7"\n',
        "[retention]\nflow_days = true\n",
        "[analysis]\nhigh_risk_ports = 23\n",
        '[analysis]\nhigh_risk_ports = ["x"]\n',
        "collection = 3\n",
        "[[[bad\n",
    ],
)
def test_invalid_settings_rejected(tmp_path: Path, text: str) -> None:
    with pytest.raises(SettingsError):
        load_settings(write(tmp_path, text))


def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(SettingsError):
        load_settings(tmp_path / "nope.toml")


def test_gateway_allowlists_override(tmp_path: Path) -> None:
    s = load_settings(write(tmp_path, '[gateway.allowlists]\nios = ["show version"]\n'))
    assert s.gateway.allowlists == {"ios": ("show version",)}


def test_ssh_defaults_verify_host_keys_from_a_local_file() -> None:
    ssh = Settings().gateway.ssh
    assert ssh.known_hosts_path == "data/ssh/known_hosts"
    assert ssh.max_output_bytes > 0
    assert ssh.terminal_width > 0
    assert ssh.prompt_settle_seconds > 0


def test_ssh_partial_override_keeps_other_defaults(tmp_path: Path) -> None:
    s = load_settings(write(tmp_path, '[gateway.ssh]\nknown_hosts_path = "data/hosts"\n'))
    assert s.gateway.ssh.known_hosts_path == "data/hosts"
    assert s.gateway.ssh.max_output_bytes == Settings().gateway.ssh.max_output_bytes
    assert s.gateway.audit_command_max_length == 256


@pytest.mark.parametrize(
    "text",
    [
        "[gateway.ssh]\nstrict_host_key_checking = false\n",
        '[gateway.ssh]\nmax_output_bytes = "big"\n',
        "[gateway.ssh]\nterminal_width = 80.5\n",
        "[gateway]\nssh = 3\n",
    ],
)
def test_invalid_ssh_settings_rejected(tmp_path: Path, text: str) -> None:
    with pytest.raises(SettingsError):
        load_settings(write(tmp_path, text))


def test_panos_api_defaults_use_the_system_trust_store() -> None:
    api = Settings().gateway.panos_api
    assert api.ca_file_path == ""
    assert api.max_output_bytes > 0


def test_panos_api_partial_override_keeps_other_defaults(tmp_path: Path) -> None:
    s = load_settings(write(tmp_path, '[gateway.panos_api]\nca_file_path = "data/ca.pem"\n'))
    assert s.gateway.panos_api.ca_file_path == "data/ca.pem"
    assert s.gateway.panos_api.max_output_bytes == Settings().gateway.panos_api.max_output_bytes
    assert s.gateway.ssh == Settings().gateway.ssh


@pytest.mark.parametrize(
    "text",
    [
        "[gateway.panos_api]\nverify_tls = false\n",
        "[gateway.panos_api]\nverify = false\n",
        '[gateway.panos_api]\nscheme = "http"\n',
        '[gateway.panos_api]\nmethod = "POST"\n',
        "[gateway.panos_api]\nca_file_path = 3\n",
        '[gateway.panos_api]\nmax_output_bytes = "big"\n',
        "[gateway]\npanos_api = 3\n",
    ],
)
def test_invalid_panos_api_settings_rejected(tmp_path: Path, text: str) -> None:
    with pytest.raises(SettingsError):
        load_settings(write(tmp_path, text))


def test_no_devices_by_default() -> None:
    assert Settings().devices == ()


def test_device_tables_are_loaded_in_order(tmp_path: Path) -> None:
    text = """
[[devices]]
name = "fw1"
vendor = "panos"
address = "fw1.example.com"
method = "api"
port = 8443
credential = "fw-edge"

[[devices]]
name = "rtr1"
vendor = "ios"
address = "192.0.2.10"
"""
    s = load_settings(write(tmp_path, text))
    assert s.devices == (
        DeviceSettings("fw1", "panos", "fw1.example.com", "api", 8443, "fw-edge"),
        DeviceSettings("rtr1", "ios", "192.0.2.10"),
    )
    assert s.devices[1].method == ""
    assert s.devices[1].port == 0
    assert s.devices[1].credential == ""


_DEVICE = 'name = "a"\nvendor = "ios"\naddress = "192.0.2.1"\n'


@pytest.mark.parametrize(
    "text",
    [
        '[[devices]]\nname = "a"\nvendor = "ios"\n',  # address missing
        '[[devices]]\nvendor = "ios"\naddress = "192.0.2.1"\n',  # name missing
        "[[devices]]\n" + _DEVICE + 'password = "x"\n',  # credentials never go in settings
        "[[devices]]\n" + _DEVICE + 'port = "22"\n',
        "[[devices]]\n" + _DEVICE + "port = true\n",
        '[[devices]]\nname = 1\nvendor = "ios"\naddress = "192.0.2.1"\n',
        'devices = "a"\n',
        "devices = [1]\n",
    ],
)
def test_invalid_device_tables_rejected(tmp_path: Path, text: str) -> None:
    with pytest.raises(SettingsError):
        load_settings(write(tmp_path, text))


def test_diff_settings_default_and_load(tmp_path: Path) -> None:
    assert Settings().collection.diff_context_lines == 3
    assert Settings().collection.diff_max_lines == 2000
    s = load_settings(
        write(tmp_path, "[collection]\ndiff_context_lines = 1\ndiff_max_lines = 50\n")
    )
    assert (s.collection.diff_context_lines, s.collection.diff_max_lines) == (1, 50)


def test_retention_staging_age_defaults_and_loads(tmp_path: Path) -> None:
    assert Settings().retention.stale_staging_hours == 24
    s = load_settings(write(tmp_path, "[retention]\nstale_staging_hours = 2\n"))
    assert s.retention.stale_staging_hours == 2
    assert s.retention.snapshot_days == 365


def test_register_review_defaults_and_loads(tmp_path: Path) -> None:
    defaults = Settings().register
    assert (defaults.warn_days, defaults.max_lifetime_days) == (30, 366)
    assert (defaults.wide_ipv4_prefix_length, defaults.wide_ipv6_prefix_length) == (16, 48)
    assert defaults.wide_port_count == 1000
    s = load_settings(write(tmp_path, "[register]\nwarn_days = 7\nwide_port_count = 10\n"))
    assert (s.register.warn_days, s.register.wide_port_count) == (7, 10)
    assert s.register.max_lifetime_days == 366
    assert s.register_path == "register.local.toml"


def test_register_table_refuses_unknown_and_mistyped_keys(tmp_path: Path) -> None:
    for text in ("[register]\nwarn_dayz = 7\n", '[register]\nwarn_days = "7"\n'):
        with pytest.raises(SettingsError):
            load_settings(write(tmp_path, text))


def test_config_commands_default_per_platform() -> None:
    commands = Settings().collection.config_commands
    assert commands == {
        "panos": "export configuration",
        "asa": "show running-config",
        "ios": "show running-config",
        "nxos": "show running-config",
        "junos": "show configuration | display set",
    }


def test_config_commands_load_and_reject_wrong_types(tmp_path: Path) -> None:
    s = load_settings(
        write(tmp_path, '[collection.config_commands]\nios = "show startup-config"\n')
    )
    assert s.collection.config_commands == {"ios": "show startup-config"}
    with pytest.raises(SettingsError):
        load_settings(write(tmp_path, "[collection.config_commands]\nios = 3\n"))
    with pytest.raises(SettingsError):
        load_settings(write(tmp_path, '[collection]\nconfig_commands = ["show running-config"]\n'))


def test_environment_defaults() -> None:
    env = Settings().environments
    assert env.names == ("prod", "staging", "dev", "shared", "external")
    assert (env.subnets, env.vlans, env.zones, env.devices) == ((), (), (), ())
    assert env.zone_patterns == ()
    assert [(p.source, p.destination, p.allowed) for p in env.pairs] == [
        ("shared", "*", True),
        ("*", "shared", True),
    ]


def test_environment_tables(tmp_path: Path) -> None:
    text = """
[environments]
names = ["prod", "dev"]

[[environments.subnets]]
prefix = "192.0.2.0/24"
environment = "prod"

[[environments.vlans]]
vlan = 120
environment = "dev"
device = "rtr-1"

[[environments.zones]]
zone = "DMZ"
environment = "dev"

[[environments.devices]]
device = "fw-1"
environment = "prod"

[[environments.zone_patterns]]
environment = "dev"
patterns = ["DEV", "lab"]

[[environments.pairs]]
source = "dev"
destination = "prod"
allowed = false
"""
    env = load_settings(write(tmp_path, text)).environments
    assert env.names == ("prod", "dev")
    assert env.subnets == (SubnetMapping("192.0.2.0/24", "prod"),)
    assert env.vlans == (VlanMapping(120, "dev", "rtr-1"),)
    assert env.zones == (ZoneMapping("DMZ", "dev"),)
    assert env.devices == (DeviceMapping("fw-1", "prod"),)
    assert env.zone_patterns == (ZonePatterns("dev", ("DEV", "lab")),)
    assert env.pairs == (PairRule("dev", "prod", False),)


@pytest.mark.parametrize(
    "text",
    [
        '[[environments.subnets]]\nprefix = "192.0.2.0/24"\n',  # no environment
        '[[environments.vlans]]\nvlan = "120"\nenvironment = "dev"\n',  # wrong type
        '[[environments.zones]]\nzone = "x"\nenvironment = "dev"\ncolour = "red"\n',  # unknown key
        '[[environments.pairs]]\nsource = "dev"\ndestination = "prod"\nallowed = 1\n',  # not bool
        "[environments]\nsubnets = []\nzones = 3\n",
        '[[environments.zone_patterns]]\nenvironment = "dev"\n',  # no patterns
        '[[environments.zone_patterns]]\nenvironment = "dev"\npatterns = "DEV"\n',  # not a list
        '[[environments.zone_patterns]]\nenvironment = "dev"\npatterns = [1]\n',  # not text
    ],
)
def test_environment_tables_reject_bad_shapes(tmp_path: Path, text: str) -> None:
    with pytest.raises(SettingsError):
        load_settings(write(tmp_path, text))


def test_netbox_is_off_by_default() -> None:
    netbox = Settings().environments.netbox
    assert netbox.enabled is False
    assert netbox.url == ""
    assert netbox.token_env == "TERMINUS_NETBOX_TOKEN"  # noqa: S105 (a variable name)
    assert netbox.rules == ()
    assert (netbox.page_size, netbox.timeout_seconds) == (200, 20.0)


def test_netbox_table_loads(tmp_path: Path) -> None:
    text = """
[environments.netbox]
enabled = true
url = "https://netbox.example.com"
token_env = "NB_TOKEN"
ca_file_path = "ca.pem"
timeout_seconds = 5
page_size = 50
max_objects = 1000
max_response_bytes = 65536

[[environments.netbox.rules]]
kind = "tag"
slug = "production"
environment = "prod"

[[environments.netbox.rules]]
kind = "tenant"
slug = "lab"
environment = "dev"
"""
    netbox = load_settings(write(tmp_path, text)).environments.netbox
    assert netbox.enabled is True
    assert netbox.url == "https://netbox.example.com"
    assert (netbox.token_env, netbox.ca_file_path) == ("NB_TOKEN", "ca.pem")
    assert (netbox.timeout_seconds, netbox.page_size) == (5.0, 50)
    assert (netbox.max_objects, netbox.max_response_bytes) == (1000, 65536)
    assert netbox.rules == (
        NetBoxRule("tag", "production", "prod"),
        NetBoxRule("tenant", "lab", "dev"),
    )


@pytest.mark.parametrize(
    "text",
    [
        "[environments.netbox]\nenabled = 1\n",  # not a bool
        '[environments.netbox]\ntoken = "abc"\n',  # a token is never a setting
        "[environments.netbox]\npage_size = 1.5\n",
        '[[environments.netbox.rules]]\nkind = "tag"\nslug = "x"\n',  # no environment
        '[[environments.netbox.rules]]\nkind = "tag"\nslug = "x"\nenvironment = "dev"\nw = 1\n',
        "[environments]\nnetbox = 3\n",
    ],
)
def test_netbox_table_rejects_bad_shapes(tmp_path: Path, text: str) -> None:
    with pytest.raises(SettingsError):
        load_settings(write(tmp_path, text))


def test_the_register_is_a_toml_file_by_default() -> None:
    assert Settings().register_path == "register.local.toml"


def test_analysis_breadth_defaults_and_overrides(tmp_path: Path) -> None:
    defaults = Settings().analysis
    assert (defaults.wide_ipv4_prefix_length, defaults.wide_ipv6_prefix_length) == (16, 48)
    assert defaults.wide_port_count == 1000
    text = "[analysis]\nwide_ipv6_prefix_length = 56\nwide_port_count = 200\n"
    s = load_settings(write(tmp_path, text))
    assert (s.analysis.wide_ipv6_prefix_length, s.analysis.wide_port_count) == (56, 200)
    assert s.analysis.wide_ipv4_prefix_length == 16


def test_batfish_defaults_and_loads(tmp_path: Path) -> None:
    defaults = Settings().batfish
    assert (defaults.host, defaults.port, defaults.ssl) == ("localhost", 9996, False)
    assert defaults.verify_ssl_certs is True
    assert (defaults.timeout_seconds, defaults.network) == (120.0, "terminus")
    assert defaults.max_upload_bytes == 256 * 1024 * 1024
    s = load_settings(
        write(tmp_path, '[batfish]\nhost = "bf.example.com"\nport = 9999\ntimeout_seconds = 30\n')
    )
    assert (s.batfish.host, s.batfish.port, s.batfish.timeout_seconds) == (
        "bf.example.com",
        9999,
        30.0,
    )
    assert s.batfish.network == "terminus"


def test_batfish_table_refuses_unknown_and_mistyped_keys(tmp_path: Path) -> None:
    for text in ("[batfish]\nhosts = 1\n", '[batfish]\nport = "9996"\n', "[batfish]\nssl = 1\n"):
        with pytest.raises(SettingsError):
            load_settings(write(tmp_path, text))
