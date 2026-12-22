"""Terminal helpers: colour, aligned tables and output sanitising."""

import os
import re
import sys

_CODES = {
    "bold": "1", "dim": "2", "red": "31", "green": "32", "yellow": "33",
    "blue": "34", "magenta": "35", "cyan": "36",
}
_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_CONTROL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f]")
_enabled = False


def setup(no_color=False):
    """Turn colour on only for a real terminal that has not opted out."""
    global _enabled
    _enabled = sys.stdout.isatty() and not no_color and "NO_COLOR" not in os.environ


def paint(text, *styles):
    if not _enabled or not styles:
        return str(text)
    return "\x1b[" + ";".join(_CODES[s] for s in styles) + "m" + str(text) + "\x1b[0m"


def clean(text, limit=0):
    """Neutralise control characters so untrusted input cannot drive the terminal."""
    text = _CONTROL.sub("?", str(text))
    if limit and len(text) > limit:
        text = text[: limit - 3] + "..."
    return text


def _width(cell):
    return len(_ANSI.sub("", cell))


def table(headers, rows):
    rows = [[str(c) for c in row] for row in rows]
    widths = [max([len(h)] + [_width(r[i]) for r in rows]) for i, h in enumerate(headers)]

    def line(cells):
        return "  ".join(c + " " * (w - _width(c)) for c, w in zip(cells, widths)).rstrip()

    out = [paint(line(headers), "bold"), line(["-" * w for w in widths])]
    return "\n".join(out + [line(r) for r in rows])
