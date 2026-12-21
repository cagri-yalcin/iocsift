"""From raw matches to a deduplicated, filtered indicator list."""

from __future__ import annotations

import fnmatch
import html
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from iocsift.extract import Kind, extract_line

MAX_INPUT_BYTES = 50 * 1024 * 1024
MAX_LINE_CHARS = 100_000

#: Domains that appear in almost every report (vendor links, schema URLs) and
#: are never the indicator. Extend with --allow or an allow-list file.
DEFAULT_ALLOW = (
    "*.microsoft.com",
    "microsoft.com",
    "*.google.com",
    "google.com",
    "*.mitre.org",
    "mitre.org",
    "*.github.com",
    "github.com",
    "*.w3.org",
    "w3.org",
    "*.virustotal.com",
    "virustotal.com",
    "*.example.com",
    "example.com",
    "example.org",
    "example.net",
    # Framework names that are also valid domains.
    "asp.net",
    "vb.net",
    "ado.net",
)

_TAG = re.compile(r"<[^>]{0,2000}>")
_LINK_ATTR = re.compile(r"""(?:href|src|action)\s*=\s*["']([^"']{1,2000})["']""", re.I)


@dataclass
class Entry:
    kind: Kind
    value: str
    count: int = 0
    first_line: int = 0
    scope: str = ""
    sources: set[str] = field(default_factory=set)
    defanged_in_source: bool = False


@dataclass
class Result:
    entries: list[Entry]
    lines: int
    dropped: dict[str, int]


def read_text(path: Path) -> str:
    if path.stat().st_size > MAX_INPUT_BYTES:
        raise ValueError(f"{path}: larger than {MAX_INPUT_BYTES // (1024 * 1024)} MB")
    text = path.read_bytes().decode("utf-8", errors="replace")
    if path.suffix.lower() in (".html", ".htm"):
        # A phishing link's target lives in href, not in the visible text, so
        # each tag is replaced by its href/src values rather than dropped.
        def keep_links(tag: re.Match[str]) -> str:
            links = _LINK_ATTR.findall(tag.group())
            return " " + " ".join(links) + " " if links else " "

        text = html.unescape(_TAG.sub(keep_links, text))
    return text


def _allowed(entry: Entry, patterns: tuple[str, ...]) -> bool:
    if entry.kind in (Kind.DOMAIN, Kind.EMAIL, Kind.URL):
        host = entry.value
        if entry.kind is Kind.EMAIL:
            host = entry.value.split("@", 1)[1]
        elif entry.kind is Kind.URL:
            host = re.sub(r"^[a-z]+://", "", entry.value, flags=re.I).split("/")[0].split(":")[0]
        return any(fnmatch.fnmatch(host, p) for p in patterns)
    return any(fnmatch.fnmatch(entry.value, p) for p in patterns)


def collect(
    sources: Iterable[tuple[str, str]],
    *,
    kinds: set[Kind] | None = None,
    allow: tuple[str, ...] = DEFAULT_ALLOW,
    include_private: bool = False,
) -> Result:
    """``sources`` is (name, text) pairs. Same value from many places -> one entry."""
    entries: dict[tuple[Kind, str], Entry] = {}
    dropped: dict[str, int] = {}
    total_lines = 0
    for name, text in sources:
        for number, line in enumerate(text.splitlines(), start=1):
            total_lines += 1
            if len(line) > MAX_LINE_CHARS:
                dropped["line too long"] = dropped.get("line too long", 0) + 1
                continue
            for found in extract_line(line, number):
                if kinds and found.kind not in kinds:
                    continue
                key = (found.kind, found.value)
                entry = entries.get(key)
                if entry is None:
                    entry = Entry(found.kind, found.value, first_line=number, scope=found.scope)
                    entries[key] = entry
                entry.count += 1
                entry.sources.add(name)
                entry.defanged_in_source |= found.defanged_in_source
    kept: list[Entry] = []
    for entry in entries.values():
        if entry.scope and entry.scope != "public" and not include_private:
            reason = f"{entry.scope} address"
            dropped[reason] = dropped.get(reason, 0) + 1
            continue
        if _allowed(entry, allow):
            dropped["allow-listed"] = dropped.get("allow-listed", 0) + 1
            continue
        kept.append(entry)
    order = list(Kind)
    kept.sort(key=lambda e: (order.index(e.kind), e.value))
    return Result(kept, total_lines, dropped)


def load_allow_file(path: Path) -> tuple[str, ...]:
    lines = path.read_text(encoding="utf-8").splitlines()
    return tuple(
        line.strip().lower() for line in lines if line.strip() and not line.startswith("#")
    )
