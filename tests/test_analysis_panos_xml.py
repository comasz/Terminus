"""The strict XML reader for stored PAN-OS configurations, with small synthetic documents."""

import pytest

from terminus.analysis import panos_xml
from terminus.analysis.panos_xml import MAX_DEPTH, Node, XmlRefused, read_document

SAMPLE = """<?xml version="1.0"?>
<config version="10.1.0">
  <devices>
    <entry name="localhost.localdomain" uuid="ignored">
      <note>  some   text  </note>
      <list><member>a</member><member> b </member><member/><other>x</other></list>
    </entry>
    <entry><unnamed/></entry>
  </devices>
</config>
"""


def test_reads_names_labels_and_trimmed_text() -> None:
    root = read_document(SAMPLE)
    assert root.tag == "config"
    devices = root.child("devices")
    assert devices is not None
    assert [e.label for e in devices.entries()] == ["localhost.localdomain"]
    entry = devices.entries()[0]
    note = entry.child("note")
    assert note is not None and note.text == "some   text"
    listing = entry.child("list")
    assert listing is not None
    assert listing.members() == ["a", "b"]  # empty members and other elements are skipped


def test_only_entries_keep_their_name_attribute() -> None:
    root = read_document('<config><x name="n"><entry name="e"/></x></config>')
    x = root.child("x")
    assert x is not None and x.label == ""
    assert [e.label for e in x.entries()] == ["e"]


def test_path_and_all() -> None:
    root = read_document("<a><b><c>1</c><c>2</c></b></a>")
    assert root.path("b", "c") is not None
    assert [n.text for n in root.path("b").all("c")] == ["1", "2"]  # type: ignore[union-attr]
    assert root.path("b", "missing", "c") is None
    assert root.path() is root
    assert root.child("nothing") is None


def test_entities_and_comments() -> None:
    root = read_document("<a><!-- comment --><?pi data?><b>x &amp; y &lt;</b></a>")
    b = root.child("b")
    assert b is not None and b.text == "x & y <"
    assert root.children == [b]


def test_unicode_text_is_kept() -> None:
    root = read_document("<a><b>zone-é</b></a>")
    assert root.path("b").text == "zone-é"  # type: ignore[union-attr]


@pytest.mark.parametrize(
    "text",
    [
        "",
        "not xml",
        "<a>",
        "<a></b>",
        "<a/><b/>",
        "<a>&undefined;</a>",
        "<a b='1' b='2'/>",
    ],
)
def test_broken_documents_are_refused(text: str) -> None:
    with pytest.raises(XmlRefused):
        read_document(text)


def test_a_document_type_is_refused_before_any_entity_is_used() -> None:
    bomb = '<!DOCTYPE a [<!ENTITY x "aaaa"><!ENTITY y "&x;&x;&x;&x;">]><a>&y;&y;&y;</a>'
    with pytest.raises(XmlRefused, match="document type"):
        read_document(bomb)
    with pytest.raises(XmlRefused, match="document type"):
        read_document('<!DOCTYPE a SYSTEM "file:///nonexistent"><a/>')


def test_an_entity_declaration_is_refused() -> None:
    # Whatever reaches the entity handler is refused as well, even without a doctype handler hit.
    with pytest.raises(XmlRefused):
        read_document('<!DOCTYPE a [<!ENTITY x "1">]><a>&x;</a>')


def test_messages_never_quote_the_document() -> None:
    marker = "SENTINEL-TEXT-123"
    for text in (f"<a>{marker}", f"<!DOCTYPE {marker}><a/>", f"<a {marker}/>"):
        with pytest.raises(XmlRefused) as caught:
            read_document(text)
        assert marker not in str(caught.value)


def test_depth_is_bounded() -> None:
    ok = "<a>" * (MAX_DEPTH) + "</a>" * MAX_DEPTH
    assert read_document(ok).tag == "a"
    too_deep = "<a>" * (MAX_DEPTH + 1) + "</a>" * (MAX_DEPTH + 1)
    with pytest.raises(XmlRefused, match="nested too deeply"):
        read_document(too_deep)


def test_element_count_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(panos_xml, "MAX_ELEMENTS", 5)
    assert read_document("<a><b/><b/><b/><b/></a>").tag == "a"
    with pytest.raises(XmlRefused, match="too many elements"):
        read_document("<a><b/><b/><b/><b/><b/></a>")


def test_text_size_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(panos_xml, "MAX_TEXT_CHARS", 10)
    assert read_document("<a>0123456789</a>").text == "0123456789"
    with pytest.raises(XmlRefused, match="too much text"):
        read_document("<a>01234567890</a>")
    # text split by child elements counts towards the same element
    with pytest.raises(XmlRefused, match="too much text"):
        read_document("<a>012345<b/>67890</a>")


def test_document_size_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(panos_xml, "MAX_DOCUMENT_CHARS", 12)
    assert read_document("<a>12345</a>").text == "12345"  # exactly 12 characters
    with pytest.raises(XmlRefused, match="larger than"):
        read_document("<a>123456</a>")


def test_only_text_is_accepted() -> None:
    with pytest.raises(XmlRefused):
        read_document(b"<a/>")  # type: ignore[arg-type]


def test_node_is_a_plain_value() -> None:
    node = Node("a", "x", "t", [Node("b")])
    assert node.child("b") == Node("b")
