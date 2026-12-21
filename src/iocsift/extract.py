"""Indicator extraction.

Text is refanged first (``hxxp`` -> ``http``, ``[.]`` -> ``.`` and friends), so a
threat report written for safe sharing yields the same indicators as the raw
log it came from. Every candidate is then validated, not just matched: an IPv4
octet over 255, a "domain" whose last label is ``pdf``, or a 32-hex-digit
string that is part of a longer one are all rejected.

The hard case is a file name such as ``loader.py`` or ``run.sh``: ``.py`` and
``.sh`` are real country-code TLDs. Bare names whose TLD is also a common file
extension are only accepted when the writer defanged them (``loader[.]py``) or
they appear inside a URL. That trades a rare missed domain for not flooding
every report with file names; it is listed in the README's limitations.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator
from dataclasses import dataclass
from enum import Enum


class Kind(str, Enum):
    URL = "url"
    DOMAIN = "domain"
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    EMAIL = "email"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    SHA512 = "sha512"
    CVE = "cve"
    ATTACK = "attack-technique"


@dataclass(frozen=True)
class Indicator:
    kind: Kind
    value: str
    line: int
    defanged_in_source: bool
    #: For IPs: "public", "private", "loopback", "documentation", ...
    scope: str = ""


# --- refang ------------------------------------------------------------------------

_REFANG = [
    (re.compile(r"\bh(?:xx|\*\*|XX)p(s?)(?=\[?:)", re.I), r"http\1"),
    (re.compile(r"\bfxp\b", re.I), "ftp"),
    (re.compile(r"\[\s*://\s*\]"), "://"),
    (re.compile(r"\[\s*:\s*\]"), ":"),
    (re.compile(r"\[\s*/\s*\]"), "/"),
    (re.compile(r"\[\s*(?:\.|dot)\s*\]|\(\s*(?:\.|dot)\s*\)|\{\s*(?:\.|dot)\s*\}", re.I), "."),
    (re.compile(r"\s\[dot\]\s|\s\(dot\)\s", re.I), "."),
    (re.compile(r"\[\s*(?:@|at)\s*\]|\(\s*(?:@|at)\s*\)", re.I), "@"),
    (re.compile(r"\\\."), "."),
]
_DEFANG_MARKERS = re.compile(
    r"hxxp|\[\.\]|\(\.\)|\[dot\]|\(dot\)|\{\.\}|\[:\]|\[at\]|\[@\]|\\\.", re.I
)


def refang(text: str) -> str:
    for pattern, replacement in _REFANG:
        text = pattern.sub(replacement, text)
    return text


def defang(kind: Kind, value: str) -> str:
    """Safe to paste into a ticket or chat: not clickable, not auto-linked."""
    if kind is Kind.URL:
        value = re.sub(r"^http", "hxxp", value, flags=re.I).replace("://", "[://]", 1)
        scheme, _, rest = value.partition("[://]")
        host, sep, path = rest.partition("/")
        return f"{scheme}[://]{host.replace('.', '[.]')}{sep}{path}"
    if kind in (Kind.DOMAIN, Kind.IPV4):
        return value.replace(".", "[.]")
    if kind is Kind.EMAIL:
        user, _, host = value.partition("@")
        return f"{user}[@]{host.replace('.', '[.]')}"
    if kind is Kind.IPV6:
        return value.replace(":", "[:]")
    return value


# --- TLDs --------------------------------------------------------------------------

#: Generic TLDs accepted for bare domains. Every two-letter TLD is a country
#: code and is accepted unless it is in FILE_EXTENSION_TLDS.
GENERIC_TLDS = frozenset(
    [
        "com",
        "net",
        "org",
        "edu",
        "gov",
        "mil",
        "int",
        "info",
        "biz",
        "name",
        "pro",
        "aero",
        "coop",
        "museum",
        "mobi",
        "asia",
        "tel",
        "travel",
        "jobs",
        "cat",
        "xxx",
        "post",
        "app",
        "dev",
        "page",
        "io",
        "ai",
        "co",
        "me",
        "tv",
        "online",
        "site",
        "website",
        "store",
        "shop",
        "tech",
        "cloud",
        "space",
        "xyz",
        "top",
        "club",
        "live",
        "life",
        "world",
        "today",
        "news",
        "blog",
        "email",
        "link",
        "click",
        "download",
        "work",
        "agency",
        "digital",
        "network",
        "systems",
        "solutions",
        "services",
        "support",
        "center",
        "company",
        "group",
        "global",
        "media",
        "social",
        "win",
        "bid",
        "loan",
        "date",
        "racing",
        "review",
        "stream",
        "trade",
        "party",
        "science",
        "men",
        "webcam",
        "cricket",
        "accountant",
        "faith",
        "icu",
        "buzz",
        "best",
        "fun",
        "host",
        "press",
        "rest",
        "wiki",
        "zone",
        "codes",
        "tools",
        "software",
        "security",
        "bank",
        "finance",
        "money",
        "credit",
        "capital",
        "ventures",
        "holdings",
        "services",
        "gmbh",
        "ltd",
        "llc",
        "inc",
        "corp",
    ]
)

#: Real TLDs that are far more often a file extension in security text.
FILE_EXTENSION_TLDS = frozenset(
    [
        "py",
        "sh",
        "rs",
        "md",
        "pl",
        "ps",
        "zip",
        "mov",
        "so",
        "js",
        "ts",
        "cs",
        "cc",
        "in",
        "am",
        "pm",
        "gz",
        "bz",
        "rb",
        "do",
        "mp",
        "ai",
    ]
)

_LABEL = r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)"
_DOMAIN = re.compile(rf"(?<![\w@.-])((?:{_LABEL}\.)+([a-z]{{2,24}}))(?![\w-])(?!\.[a-z0-9])", re.I)
_URL = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`)\]}]+", re.I)
_EMAIL = re.compile(rf"(?<![\w.+-])([\w.+-]{{1,64}}@(?:{_LABEL}\.)+[a-z]{{2,24}})(?![\w-])", re.I)
# Not preceded by a word character or dot ("v2.0.1.3", "1.2.3.4.5"); a dot may
# follow when it ends the sentence, but not when another number follows.
_IPV4 = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?!\d|\.\d)")
#: Words that make a dotted quad a version number, not an address.
_VERSION_CONTEXT = re.compile(
    r"(?:version|ver\.?|firmware|build|release|driver|agent|v)\s*:?\s*$", re.I
)
_IPV6 = re.compile(r"(?<![\w:])((?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4})(?![\w:])", re.I)
_HEX = re.compile(
    r"(?<![0-9a-f])([0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{128})(?![0-9a-f])", re.I
)
_CVE = re.compile(r"\bCVE-(\d{4})-(\d{4,7})\b", re.I)
_ATTACK = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b")

_HASH_KINDS = {32: Kind.MD5, 40: Kind.SHA1, 64: Kind.SHA256, 128: Kind.SHA512}
_TRAILING = ".,;:!?"


def _was_defanged(name: str, raw: str) -> bool:
    """Did the writer defang this very name (``evil[.]py``), not just the line?"""
    lowered = raw.lower()
    return any(
        name.replace(".", marker) in lowered
        for marker in ("[.]", "(.)", "{.}", "[dot]", "(dot)", " [dot] ", "\\.")
    )


def _tld_ok(tld: str, *, defanged: bool) -> bool:
    tld = tld.lower()
    if len(tld) == 2:
        return defanged or tld not in FILE_EXTENSION_TLDS
    return tld in GENERIC_TLDS


def ip_scope(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    documentation = (
        ipaddress.ip_network("192.0.2.0/24"),
        ipaddress.ip_network("198.51.100.0/24"),
        ipaddress.ip_network("203.0.113.0/24"),
        ipaddress.ip_network("2001:db8::/32"),
    )
    if any(address in net for net in documentation if net.version == address.version):
        return "documentation"
    if address.is_loopback:
        return "loopback"
    if address.is_link_local:
        return "link-local"
    if address.is_private:
        return "private"
    if address.is_multicast:
        return "multicast"
    if address.is_reserved or address.is_unspecified:
        return "reserved"
    return "public"


def extract_line(raw: str, number: int) -> Iterator[Indicator]:
    defanged_line = bool(_DEFANG_MARKERS.search(raw))
    text = refang(raw)
    taken: list[tuple[int, int]] = []

    def free(start: int, end: int) -> bool:
        return all(end <= s or start >= e for s, e in taken)

    for m in _URL.finditer(text):
        url = m.group().rstrip(_TRAILING)
        taken.append((m.start(), m.start() + len(url)))
        yield Indicator(Kind.URL, url, number, defanged_line)
        host = re.sub(r"^[a-z]+://", "", url, flags=re.I).split("/")[0].split("@")[-1]
        host = host.rsplit(":", 1)[0] if host.count(":") == 1 else host.strip("[]")
        try:
            address = ipaddress.ip_address(host)
            kind = Kind.IPV4 if address.version == 4 else Kind.IPV6
            yield Indicator(kind, str(address), number, defanged_line, ip_scope(address))
        except ValueError:
            if "." in host:
                yield Indicator(Kind.DOMAIN, host.lower(), number, defanged_line)

    for m in _EMAIL.finditer(text):
        if not free(m.start(), m.end()):
            continue
        mail = m.group(1)
        if not _tld_ok(mail.rsplit(".", 1)[1], defanged=True):
            continue
        taken.append((m.start(), m.end()))
        yield Indicator(Kind.EMAIL, mail.lower(), number, defanged_line)
        # The sending domain is an indicator of its own (block lists, DNS logs).
        yield Indicator(Kind.DOMAIN, mail.split("@", 1)[1].lower(), number, defanged_line)

    for m in _IPV4.finditer(text):
        if not free(m.start(), m.end()):
            continue
        if _VERSION_CONTEXT.search(text[max(0, m.start() - 16) : m.start()]):
            continue  # "Firmware 4.4.4.4": a version, even though it parses
        try:
            ip4 = ipaddress.IPv4Address(m.group(1))
        except ValueError:
            continue  # 999.1.1.1, leading zeros
        taken.append((m.start(), m.end()))
        yield Indicator(Kind.IPV4, str(ip4), number, defanged_line, ip_scope(ip4))

    for m in _IPV6.finditer(text):
        if not free(m.start(), m.end()) or m.group(1).count(":") < 2:
            continue
        try:
            address6 = ipaddress.IPv6Address(m.group(1))
        except ValueError:
            continue  # times such as 10:30:00, MAC fragments
        if address6.is_unspecified or (
            m.group(1).replace(":", "").isdigit() and len(m.group(1)) <= 8
        ):
            continue
        taken.append((m.start(), m.end()))
        yield Indicator(Kind.IPV6, str(address6), number, defanged_line, ip_scope(address6))

    for m in _DOMAIN.finditer(text):
        if not free(m.start(), m.end()):
            continue
        name = m.group(1).rstrip(_TRAILING).lower()
        if not _tld_ok(m.group(2), defanged=_was_defanged(name, raw)):
            continue
        if all(label.isdigit() for label in name.split(".")[:-1]):
            continue
        taken.append((m.start(), m.end()))
        yield Indicator(Kind.DOMAIN, name, number, defanged_line)

    for m in _HEX.finditer(text):
        value = m.group(1).lower()
        if len(set(value)) < 4:
            continue  # 000000..., ffffffff...
        yield Indicator(_HASH_KINDS[len(value)], value, number, defanged_line)

    for m in _CVE.finditer(text):
        yield Indicator(Kind.CVE, f"CVE-{m.group(1)}-{m.group(2)}", number, defanged_line)

    for m in _ATTACK.finditer(text):
        yield Indicator(Kind.ATTACK, m.group(1), number, defanged_line)
