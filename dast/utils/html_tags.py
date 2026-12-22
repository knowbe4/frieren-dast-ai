"""Find tags in HTML written by the target, in time proportional to its size.

One regular expression for a whole element (``<script[^>]*>.*?</script>``) reads the rest
of the page again for every tag that is never closed, so a small hostile page can stop the
event loop for minutes. Here each search starts where the last one ended, and a tag with no
end stops the scan.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from functools import lru_cache


@lru_cache(maxsize=16)
def _start_of(tag: str) -> "re.Pattern[str]":
    return re.compile(rf"<{tag}(?=[\s/>])", re.IGNORECASE)


def open_tags(page: str, name: str) -> Iterator[tuple[str, int]]:
    """(attributes, position after the ``>``) of each opening ``name`` tag."""
    start, at = _start_of(re.escape(name)), 0
    while (match := start.search(page, at)) is not None:
        end = page.find(">", match.end())
        if end < 0:
            return
        at = end + 1
        yield page[match.end():end], at


def script_elements(page: str) -> Iterator[tuple[str, str]]:
    """(attributes, content) of each closed script element. As in a browser, the content
    runs to the first ``</script``, whatever that end tag has before its ``>``."""
    start, close, at = _start_of("script"), _start_of("/script"), 0
    while (match := start.search(page, at)) is not None:
        end = page.find(">", match.end())
        closing = close.search(page, end + 1) if end >= 0 else None
        if closing is None:
            return
        yield page[match.end():end], page[end + 1:closing.start()]
        at = closing.end()
