from __future__ import annotations

import pytest

from iocsift.extract import Kind, defang, extract_line, refang


def found(line: str) -> set[tuple[str, str]]:
    return {(i.kind.value, i.value) for i in extract_line(line, 1)}


# --- refang / defang ----------------------------------------------------------------


@pytest.mark.parametrize(
    "defanged,live",
    [
        ("hxxp://evil[.]com/x", "http://evil.com/x"),
        ("hXXps[:]//evil[.]com", "https://evil.com"),
        ("evil(.)com", "evil.com"),
        ("evil[dot]com", "evil.com"),
        ("evil{.}com", "evil.com"),
        ("user[at]evil[.]com", "user@evil.com"),
        ("user[@]evil[.]com", "user@evil.com"),
        ("1.2.3[.]4", "1.2.3.4"),
        ("evil\\.com", "evil.com"),
    ],
)
def test_refang(defanged: str, live: str) -> None:
    assert refang(defanged) == live


@pytest.mark.parametrize(
    "kind,value,safe",
    [
        (Kind.URL, "https://evil.com/a.php", "hxxps[://]evil[.]com/a.php"),
        (Kind.DOMAIN, "evil.co.uk", "evil[.]co[.]uk"),
        (Kind.IPV4, "185.220.101.4", "185[.]220[.]101[.]4"),
        (Kind.EMAIL, "a.b@evil.com", "a.b[@]evil[.]com"),
        (Kind.SHA256, "ab" * 32, "ab" * 32),
    ],
)
def test_defang_is_not_clickable_and_round_trips(kind: Kind, value: str, safe: str) -> None:
    assert defang(kind, value) == safe
    if kind is not Kind.SHA256:
        assert refang(safe) == value


# --- what must be found ---------------------------------------------------------------


@pytest.mark.parametrize(
    "line,expected",
    [
        (
            "C2 at hxxps://update-cdn[.]top/gate.php",
            {("url", "https://update-cdn.top/gate.php"), ("domain", "update-cdn.top")},
        ),
        ("beacon to 45.33.32[.]156:443", {("ipv4", "45.33.32.156")}),
        (
            "contact billing[@]invoice-portal[.]xyz",
            {("email", "billing@invoice-portal.xyz"), ("domain", "invoice-portal.xyz")},
        ),
        ("md5 44d88612fea8a8f36de82e1278abb02f", {("md5", "44d88612fea8a8f36de82e1278abb02f")}),
        (
            "sha1 3395856ce81f2b7382dee72602f798b642f14140",
            {("sha1", "3395856ce81f2b7382dee72602f798b642f14140")},
        ),
        (
            "exploits CVE-2024-3400 and cve-2021-44228",
            {("cve", "CVE-2024-3400"), ("cve", "CVE-2021-44228")},
        ),
        (
            "technique T1059.001 then T1021",
            {("attack-technique", "T1059.001"), ("attack-technique", "T1021")},
        ),
        (
            "ipv6 2a03:2880:f12f:83:face:b00c:0:25de seen",
            {("ipv6", "2a03:2880:f12f:83:face:b00c:0:25de")},
        ),
        ("dropper loader[.]py hosted", {("domain", "loader.py")}),
        (
            "http://203.0.113.9:8080/a",
            {("url", "http://203.0.113.9:8080/a"), ("ipv4", "203.0.113.9")},
        ),
        ("evil-site.ru.", {("domain", "evil-site.ru")}),
        # Found by scripts/benchmark.py: a sentence-final dot hid the address.
        ("C2 lived at 45.33.32.156.", {("ipv4", "45.33.32.156")}),
    ],
)
def test_finds(line: str, expected: set[tuple[str, str]]) -> None:
    assert expected <= found(line), found(line)


# --- what must not be found -------------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        "see the attached report.pdf and notes.docx",
        "ran stage2.py then run.sh",
        "version 1.2.3 and build 10.0.19045",
        "at 10:30:00 the job restarted",
        "999.1.1.1 is not an address",
        "std::vector<int> x;",
        "hash 00000000000000000000000000000000 is a placeholder",
        "id 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08ff is too long",
        "file named config.json and image.png",
        "the value 3.14159 is pi",
        # Found by scripts/benchmark.py: versions that parse as addresses.
        "Agent v2.0.1.3 was installed",
        "Firmware 4.4.4.4 shipped with the router",
        "build 1.2.3.4 of the agent",
    ],
)
def test_ignores(line: str) -> None:
    assert found(line) == set(), found(line)


def test_ip_scope_is_reported(tmp_path: object) -> None:
    scopes = {
        i.value: i.scope for i in extract_line("10.0.0.5 127.0.0.1 8.8.8.8 192.0.2.1 fe80::1", 1)
    }
    assert scopes == {
        "10.0.0.5": "private",
        "127.0.0.1": "loopback",
        "8.8.8.8": "public",
        "192.0.2.1": "documentation",
        "fe80::1": "link-local",
    }


def test_defanged_flag_is_per_line() -> None:
    (clean,) = [i for i in extract_line("8.8.8.8", 1)]
    (dirty,) = [i for i in extract_line("8.8.8[.]8", 1)]
    assert not clean.defanged_in_source and dirty.defanged_in_source
