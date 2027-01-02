"""A small, strict reader for the PAN-OS configuration XML kept in a snapshot.

The stored text is already redacted, but it is still data from a device, so it is read with
care. The reader builds a plain tree of :class:`Node` values and nothing else:

- a document type declaration is refused, so no entity can be declared or expanded;
- the depth, the number of elements, the size of the text and the length of one text value
  are bounded;
- only what analysis needs is kept: element names, the ``name`` attribute of an ``entry``
  and the trimmed text of an element. Other attributes, comments and processing instructions
  are dropped.

Nothing here reads a file, a clock or the network. Error messages never quote the document.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from xml.parsers import expat

#: The most characters of XML that are read.
MAX_DOCUMENT_CHARS = 64 * 1024 * 1024
#: The deepest nesting accepted. Real configurations are well below 30.
MAX_DEPTH = 100
#: The most elements in one document.
MAX_ELEMENTS = 2_000_000
#: The longest text value of one element.
MAX_TEXT_CHARS = 1_000_000


class XmlRefused(ValueError):
    """The document cannot be read safely. The message never contains document text."""


@dataclass(slots=True)
class Node:
    """One element: its name, its ``name`` attribute (for an ``entry``), its text and children."""

    tag: str
    label: str = ""
    text: str = ""
    children: list[Node] = field(default_factory=list)

    def child(self, tag: str) -> Node | None:
        """The first child element called ``tag``, or ``None``."""
        for node in self.children:
            if node.tag == tag:
                return node
        return None

    def all(self, tag: str) -> Iterator[Node]:
        """Every child element called ``tag``, in document order."""
        return (node for node in self.children if node.tag == tag)

    def path(self, *tags: str) -> Node | None:
        """The element found by following ``tags`` from this one, or ``None``."""
        node: Node | None = self
        for tag in tags:
            if node is None:
                return None
            node = node.child(tag)
        return node

    def members(self) -> list[str]:
        """The text of every ``member`` child that has text, in order."""
        return [n.text for n in self.children if n.tag == "member" and n.text]

    def entries(self) -> list[Node]:
        """Every ``entry`` child that has a ``name``, in order."""
        return [n for n in self.children if n.tag == "entry" and n.label]


def read_document(text: str) -> Node:
    """The root element of ``text``. Raises :class:`XmlRefused` for anything unsafe or broken."""
    if not isinstance(text, str):
        raise XmlRefused("the configuration is not text")
    if len(text) > MAX_DOCUMENT_CHARS:
        raise XmlRefused("the configuration is larger than the reader accepts")
    builder = _Builder()
    parser = expat.ParserCreate()
    parser.buffer_text = True
    parser.ordered_attributes = False
    parser.StartElementHandler = builder.start
    parser.EndElementHandler = builder.end
    parser.CharacterDataHandler = builder.characters
    parser.StartDoctypeDeclHandler = builder.doctype
    parser.EntityDeclHandler = builder.entity
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    try:
        parser.Parse(text, True)
    except expat.ExpatError as exc:
        raise XmlRefused("the configuration is not well-formed XML") from exc
    return builder.result()


class _Builder:
    def __init__(self) -> None:
        self._stack: list[Node] = []
        self._text: list[list[str]] = []
        self._size: list[int] = []
        self._root: Node | None = None
        self._count = 0

    def doctype(self, *_: object) -> None:
        raise XmlRefused("the configuration declares a document type")

    def entity(self, *_: object) -> None:
        raise XmlRefused("the configuration declares an entity")

    def start(self, tag: str, attrs: dict[str, str]) -> None:
        self._count += 1
        if self._count > MAX_ELEMENTS:
            raise XmlRefused("the configuration has too many elements")
        if len(self._stack) >= MAX_DEPTH:
            raise XmlRefused("the configuration is nested too deeply")
        node = Node(tag, attrs.get("name", "") if tag == "entry" else "")
        if self._stack:
            self._stack[-1].children.append(node)
        elif self._root is not None:
            raise XmlRefused("the configuration has more than one root element")
        else:
            self._root = node
        self._stack.append(node)
        self._text.append([])
        self._size.append(0)

    def characters(self, data: str) -> None:
        if not self._stack:
            return
        self._size[-1] += len(data)
        if self._size[-1] > MAX_TEXT_CHARS:
            raise XmlRefused("an element of the configuration holds too much text")
        self._text[-1].append(data)

    def end(self, _tag: str) -> None:
        node = self._stack.pop()
        node.text = "".join(self._text.pop()).strip()
        self._size.pop()

    def result(self) -> Node:
        if self._root is None:  # pragma: no cover - expat raises first on an empty document
            raise XmlRefused("the configuration is empty")
        return self._root
