from __future__ import annotations

import csv
import io
import json
import re
from pathlib import Path

import pytest

from iocsift.cli import main
from iocsift.collect import collect

REPORT = """\
Phishing kit hosted at hxxps://login-micros0ft[.]com/owa and 185.220.101[.]4
Second stage from 185.220.101.4 again; dropper 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
Exploits CVE-2023-4966, technique T1190. Reply-to billing[@]invoice-portal[.]xyz
Internal host 10.0.4.12; reference https://www.microsoft.com/security; file stage2.py
"""


def run(capsys: pytest.CaptureFixture[str], tmp_path: Path, *args: str, text: str = REPORT) -> str:
    source = tmp_path / "report.txt"
    source.write_text(text, encoding="utf-8")
    assert main([str(source), *args]) == 0
    return capsys.readouterr().out


def test_default_output_is_defanged(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    out = run(capsys, tmp_path)
    assert "185[.]220[.]101[.]4  x2" in out
    assert "hxxps[://]login-micros0ft[.]com/owa" in out
    assert "http" not in out.replace("hxxp", "")


def test_refang_prints_live_values(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    out = run(capsys, tmp_path, "--refang")
    assert "https://login-micros0ft.com/owa" in out


def test_noise_is_dropped_and_counted(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    out = run(capsys, tmp_path)
    assert "10.0.4.12" not in out and "microsoft" not in out and "stage2" not in out
    assert "allow-listed" in out and "private address" in out


def test_include_private_and_no_default_allow(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    out = run(capsys, tmp_path, "--include-private", "--no-default-allow", "--refang")
    assert "10.0.4.12" in out and "www.microsoft.com" in out


def test_type_filter(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    out = run(capsys, tmp_path, "--type", "cve", "--type", "attack-technique")
    lines = [line for line in out.splitlines() if line and "indicator(s)" not in line]
    assert {line.split()[0] for line in lines} == {"CVE", "ATT&CK"}


def test_json(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    data = json.loads(run(capsys, tmp_path, "-f", "json"))
    ip = next(i for i in data["indicators"] if i["type"] == "ipv4")
    assert ip["count"] == 2 and ip["first_line"] == 1 and ip["value"] == "185[.]220[.]101[.]4"
    assert data["summary"]["by_kind"]["cve"] == 1


def test_csv_cannot_carry_a_formula(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    out = run(capsys, tmp_path, "-f", "csv", "--refang", text="mail +1@evil-mail.ru now\n")
    rows = list(csv.reader(io.StringIO(out)))
    email = next(r for r in rows if r[0] == "email")
    assert email[1] == "'+1@evil-mail.ru"


def test_stix_bundle_is_valid_and_reproducible(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    args = ("-f", "stix", "--created", "2026-12-21T00:00:00Z")
    first = run(capsys, tmp_path, *args)
    second = run(capsys, tmp_path, *args)
    assert first == second
    bundle = json.loads(first)
    assert bundle["type"] == "bundle" and bundle["id"].startswith("bundle--")
    types = {o["type"] for o in bundle["objects"]}
    assert types == {"indicator", "vulnerability", "attack-pattern"}
    for obj in bundle["objects"]:
        assert obj["spec_version"] == "2.1"
        assert re.fullmatch(r"[a-z-]+--[0-9a-f-]{36}", obj["id"])
        if obj["type"] == "indicator":
            assert obj["pattern_type"] == "stix" and obj["valid_from"] == "2026-12-21T00:00:00.000Z"
    patterns = {o["pattern"] for o in bundle["objects"] if o["type"] == "indicator"}
    assert "[ipv4-addr:value = '185.220.101.4']" in patterns
    assert any(p.startswith("[file:hashes.'SHA-256' = ") for p in patterns)


def test_a_quote_in_a_url_cannot_break_out_of_the_stix_pattern(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    hostile = "http://evil-cdn.top/a?q=x'] OR [ipv4-addr:value = '0.0.0.0\n"
    bundle = json.loads(run(capsys, tmp_path, "-f", "stix", text=hostile))
    (url,) = [o for o in bundle["objects"] if o.get("pattern", "").startswith("[url:")]
    body = url["pattern"][len("[url:value = '") : -len("']")]
    # Every quote inside the literal is escaped, so the pattern has one comparison.
    assert re.search(r"(?<!\\)'", body) is None


def test_html_attributes_are_read(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    page = tmp_path / "mail.html"
    page.write_text(
        '<p>Click <a href="https://pay-verify.top/login">here</a></p>', encoding="utf-8"
    )
    assert main([str(page), "--refang"]) == 0
    assert "https://pay-verify.top/login" in capsys.readouterr().out


def test_missing_file_is_an_error(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    assert main([str(tmp_path / "nope.txt")]) == 2
    assert "iocsift: error" in capsys.readouterr().err


def test_same_value_from_two_files_is_one_entry() -> None:
    result = collect([("a", "8.8.4.4"), ("b", "dns 8.8.4.4")])
    (entry,) = result.entries
    assert entry.count == 2 and entry.sources == {"a", "b"}


def test_overlong_lines_are_skipped_and_counted() -> None:
    result = collect([("a", "x" * 200_000 + " 8.8.4.4")])
    assert result.entries == [] and result.dropped == {"line too long": 1}
