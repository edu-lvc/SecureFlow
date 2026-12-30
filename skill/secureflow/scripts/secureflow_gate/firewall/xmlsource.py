"""Edits an XML document by changing only the characters that must change.

Serializing a parsed tree would reformat the whole file, drop comments and CDATA, and make
the diff useless for review.  This module maps every element to its position in the
original text and applies small splices instead.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union
from xml.sax.saxutils import escape

from .model import FirewallError

Content = Union[None, str, Sequence["Item"]]  # type: ignore[misc]
Item = Tuple[str, Content]

_MARKUP = re.compile(
    r"<!--.*?-->|<!\[CDATA\[.*?\]\]>|<\?.*?\?>|</(?P<close>[^\s>]+)\s*>"
    r"|<(?P<open>[^\s/>!?]+)(?P<attrs>(?:\"[^\"]*\"|'[^']*'|[^>\"'])*?)(?P<empty>/?)>",
    re.DOTALL,
)


class Span:
    __slots__ = ("tag", "start", "open_end", "close_start", "end", "children", "parent")

    def __init__(self, tag: str, start: int, open_end: int, parent: Optional["Span"]) -> None:
        self.tag, self.start, self.open_end, self.parent = tag, start, open_end, parent
        self.close_start = self.end = open_end
        self.children: List["Span"] = []


def _scan(text: str) -> Span:
    root: Optional[Span] = None
    current: Optional[Span] = None
    for match in _MARKUP.finditer(text):
        if match.group("open"):
            span = Span(match.group("open"), match.start(), match.end(), current)
            if current is not None:
                current.children.append(span)
            elif root is None:
                root = span
            if not match.group("empty"):
                current = span
        elif match.group("close"):
            if current is None or current.tag != match.group("close"):
                raise FirewallError("The structure of the XML file could not be mapped; it was not edited.")
            current.close_start, current.end = match.start(), match.end()
            current = current.parent
    if root is None or current is not None:
        raise FirewallError("The structure of the XML file could not be mapped; it was not edited.")
    return root


class XmlSource:
    """One revision of a document: positions from the text, meaning from ElementTree."""

    def __init__(self, text: str, root: ET.Element) -> None:
        self.text = text
        self.newline = "\r\n" if "\r\n" in text else "\n"
        self._spans: Dict[Any, Any] = {}
        self._edits: List[Tuple[int, int, str]] = []
        self.root = root
        self._map(root, _scan(text))

    def _map(self, element: ET.Element, span: Span) -> None:
        # Both readers must agree on every element; otherwise nothing is edited.
        stack = [(element, span)]
        while stack:
            node, place = stack.pop()
            children = list(node)
            if node.tag != place.tag or len(children) != len(place.children):
                raise FirewallError("The structure of the XML file could not be mapped; it was not edited.")
            self._spans[node] = place
            stack.extend(zip(children, place.children))

    def _splice(self, start: int, end: int, text: str) -> None:
        self._edits.append((start, end, text))

    def result(self) -> str:
        text = self.text
        last = len(text) + 1
        for start, end, replacement in sorted(self._edits, key=lambda e: (e[0], e[1]), reverse=True):
            if end > last:
                raise FirewallError("Two changes overlap; split them into separate edits.")
            text = text[:start] + replacement + text[end:]
            last = start
        return text

    # --- layout ----------------------------------------------------------------------

    def _indent_of(self, position: int) -> Optional[str]:
        """Indentation of an element that starts its own line, otherwise ``None``."""
        line = self.text.rfind("\n", 0, position) + 1
        lead = self.text[line:position]
        return lead if line and not lead.strip() else None

    def _unit(self, parent: Span) -> str:
        outer = self._indent_of(parent.start)
        probe: Optional[Span] = parent
        while probe is not None:
            if probe.children:
                inner, own = self._indent_of(probe.children[0].start), self._indent_of(probe.start)
                if inner is not None and inner.startswith(own or ""):
                    return inner[len(own or "") :] or "  "
            probe = probe.parent
        return "\t" if outer and "\t" in outer else "  "

    def _child_indent(self, parent: Span) -> Optional[str]:
        """Indentation for a new child, or ``None`` in a file written without line breaks."""
        for child in parent.children:
            return self._indent_of(child.start)
        own = self._indent_of(parent.start)
        if own is None:
            return None if parent.parent is not None else ""
        return own + self._unit(parent)

    def _render(self, item: Item, indent: Optional[str], unit: str) -> str:
        name, content = item
        tag = name.split(" ", 1)[0]
        if content is None or isinstance(content, str):
            return "<%s>%s</%s>" % (name, escape(content or ""), tag)
        if indent is None:
            return "<%s>%s</%s>" % (name, "".join(self._render(child, None, unit) for child in content), tag)
        inner = indent + unit
        lines = [inner + self._render(child, inner, unit) for child in content]
        return self.newline.join(["<%s>" % name] + lines + ["%s</%s>" % (indent, tag)])

    # --- operations ------------------------------------------------------------------

    def insert(self, parent: ET.Element, item: Item, before: Optional[ET.Element] = None, after: Optional[ET.Element] = None) -> None:
        span = self._spans[parent]
        indent = self._child_indent(span)
        self._insert_raw(span, self._render(item, indent, self._unit(span)), indent, before, after)

    def append_text(self, parent: ET.Element, raw: str) -> None:
        """Append markup that the caller has already parsed and accepted."""
        span = self._spans[parent]
        self._insert_raw(span, raw, self._child_indent(span), None, None)

    def _insert_raw(
        self, span: Span, raw: str, indent: Optional[str], before: Optional[ET.Element], after: Optional[ET.Element]
    ) -> None:
        if before is not None:
            place = self._spans[before].start
            self._splice(place, place, raw + ("" if indent is None else self.newline + indent))
            return
        if after is None and span.children:
            place = span.children[-1].end
        elif after is not None:
            place = self._spans[after].end
        else:
            self._fill(span, raw if indent is None else self.newline + indent + raw + self.newline + (self._indent_of(span.start) or ""))
            return
        self._splice(place, place, raw if indent is None else self.newline + indent + raw)

    def _fill(self, span: Span, content: str) -> None:
        """Replace the whole content of an element, opening it if it is self-closing."""
        if span.close_start == span.open_end == span.end and self.text[span.open_end - 2 : span.open_end] == "/>":
            opening = self.text[span.start : span.open_end - 2].rstrip()
            self._splice(span.start, span.end, "%s>%s</%s>" % (opening, content, span.tag))
        else:
            self._splice(span.open_end, span.close_start, content)

    def set_text(self, element: ET.Element, value: str) -> None:
        self._fill(self._spans[element], escape(value))

    def set_child(self, parent: ET.Element, tag: str, value: str, after: Sequence[str] = ()) -> None:
        """Set the text of a child, creating it if needed (after the last of ``after``)."""
        child = parent.find(tag)
        if child is not None:
            if (child.text or "") != value or len(child):
                self.set_text(child, value)
            return
        anchor = next((node for name in reversed(after) for node in [parent.find(name)] if node is not None), None)
        self.insert(parent, (tag, value), after=anchor)

    def replace(self, element: ET.Element, item: Item) -> None:
        span = self._spans[element]
        indent = self._indent_of(span.start)
        self._splice(span.start, span.end, self._render(item, indent, self._unit(span.parent or span)))

    def remove(self, element: ET.Element) -> None:
        span = self._spans[element]
        start, end = span.start, span.end
        if self._indent_of(start) is not None:
            start = self.text.rfind("\n", 0, start)
            start -= 1 if start and self.text[start - 1] == "\r" else 0
        parent = span.parent
        if parent is not None and len(parent.children) == 1 and not self.text[parent.open_end : span.start].strip():
            # The last child leaves: do not keep a line with only the closing tag.
            if not self.text[span.end : parent.close_start].strip():
                start, end = parent.open_end, parent.close_start
        self._splice(start, end, "")

    def move(self, element: ET.Element, before: Optional[ET.Element] = None, after: Optional[ET.Element] = None) -> None:
        span = self._spans[element]
        assert span.parent is not None
        raw = self.text[span.start : span.end]
        self.remove(element)
        self._insert_raw(span.parent, raw, self._indent_of(span.start), before, after)
