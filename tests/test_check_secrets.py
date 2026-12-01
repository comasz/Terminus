import check_secrets


def test_private_key_block_is_flagged() -> None:
    text = "-----BEGIN " + "RSA PRIVATE KEY-----\nabc\n"
    assert check_secrets.scan_text("k.txt", text) == ["k.txt:1: private key block"]


def test_device_secret_lines_are_flagged() -> None:
    text = "enable secret 9 $9$abcdefghijkl\nsnmp-server community hunter2 RO\n"
    assert len(check_secrets.scan_text("c.cfg", text)) == 2


def test_synthetic_marker_allows_a_line() -> None:
    assert check_secrets.scan_text("c.cfg", "enable secret 9 $9$abcdefgh SYNTHETIC\n") == []


def test_placeholders_and_plain_text_pass() -> None:
    assert check_secrets.scan_text("n.md", "snmp-server community <redacted>\nhello\n") == []
