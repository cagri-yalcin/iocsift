"""Text, JSON, CSV and STIX 2.1 output."""

from __future__ import annotations

import csv
import io
import json
import uuid
from datetime import datetime, timezone

from iocsift import __version__
from iocsift.collect import Entry, Result
from iocsift.extract import Kind, defang

#: Fixed namespace so the same indicator always gets the same STIX id, in any
#: run, on any machine: re-importing a bundle updates objects instead of
#: duplicating them.
STIX_NAMESPACE = uuid.UUID("6b1f7a55-5e0f-4c7e-9a3c-1d4f2b8e9c01")

_FORMULA = ("=", "+", "-", "@", "\t", "\r")

_LABELS = {
    Kind.URL: "URL",
    Kind.DOMAIN: "Domain",
    Kind.IPV4: "IPv4",
    Kind.IPV6: "IPv6",
    Kind.EMAIL: "E-mail",
    Kind.MD5: "MD5",
    Kind.SHA1: "SHA-1",
    Kind.SHA256: "SHA-256",
    Kind.SHA512: "SHA-512",
    Kind.CVE: "CVE",
    Kind.ATTACK: "ATT&CK",
}


def _shown(entry: Entry, defanged: bool) -> str:
    return defang(entry.kind, entry.value) if defanged else entry.value


def render_text(result: Result, *, defanged: bool) -> str:
    if not result.entries:
        out = ["no indicators found"]
    else:
        width = max(len(_LABELS[e.kind]) for e in result.entries)
        out = []
        for e in result.entries:
            extra = f"  [{e.scope}]" if e.scope and e.scope != "public" else ""
            times = f"  x{e.count}" if e.count > 1 else ""
            out.append(f"{_LABELS[e.kind]:<{width}}  {_shown(e, defanged)}{extra}{times}")
    summary = f"{len(result.entries)} indicator(s) from {result.lines} line(s)"
    if result.dropped:
        summary += " - dropped " + ", ".join(
            f"{n} {why}" for why, n in sorted(result.dropped.items())
        )
    return "\n".join([*out, "", summary]) + "\n"


def render_json(result: Result, *, defanged: bool) -> str:
    return (
        json.dumps(
            {
                "tool": "iocsift",
                "version": __version__,
                "defanged": defanged,
                "summary": {
                    "indicators": len(result.entries),
                    "lines": result.lines,
                    "dropped": result.dropped,
                    "by_kind": {
                        k.value: sum(1 for e in result.entries if e.kind is k)
                        for k in Kind
                        if any(e.kind is k for e in result.entries)
                    },
                },
                "indicators": [
                    {
                        "type": e.kind.value,
                        "value": _shown(e, defanged),
                        "count": e.count,
                        "first_line": e.first_line,
                        "scope": e.scope or None,
                        "sources": sorted(e.sources),
                    }
                    for e in result.entries
                ],
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n"
    )


def _cell(value: str) -> str:
    # "+1@mail.example" is a valid address and a spreadsheet formula.
    return f"'{value}" if value.startswith(_FORMULA) else value


def render_csv(result: Result, *, defanged: bool) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(["type", "value", "count", "first_line", "scope", "sources"])
    for e in result.entries:
        writer.writerow(
            [
                e.kind.value,
                _cell(_shown(e, defanged)),
                e.count,
                e.first_line,
                e.scope,
                _cell(";".join(sorted(e.sources))),
            ]
        )
    return buffer.getvalue()


def _stix_string(value: str) -> str:
    """Quote for a STIX pattern: a stray ' would end the literal early."""
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"


_PATTERN = {
    Kind.URL: "url:value",
    Kind.DOMAIN: "domain-name:value",
    Kind.IPV4: "ipv4-addr:value",
    Kind.IPV6: "ipv6-addr:value",
    Kind.EMAIL: "email-addr:value",
    Kind.MD5: "file:hashes.MD5",
    Kind.SHA1: "file:hashes.'SHA-1'",
    Kind.SHA256: "file:hashes.'SHA-256'",
    Kind.SHA512: "file:hashes.'SHA-512'",
}


def render_stix(result: Result, *, created: datetime | None = None, name: str = "") -> str:
    stamp = (created or datetime.now(timezone.utc)).astimezone(timezone.utc)
    ts = stamp.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    objects: list[dict[str, object]] = []
    for e in result.entries:
        sid = uuid.uuid5(STIX_NAMESPACE, f"{e.kind.value}:{e.value}")
        if e.kind is Kind.CVE:
            objects.append(
                {
                    "type": "vulnerability",
                    "spec_version": "2.1",
                    "id": f"vulnerability--{sid}",
                    "created": ts,
                    "modified": ts,
                    "name": e.value,
                    "external_references": [{"source_name": "cve", "external_id": e.value}],
                }
            )
            continue
        if e.kind is Kind.ATTACK:
            objects.append(
                {
                    "type": "attack-pattern",
                    "spec_version": "2.1",
                    "id": f"attack-pattern--{sid}",
                    "created": ts,
                    "modified": ts,
                    "name": e.value,
                    "external_references": [
                        {"source_name": "mitre-attack", "external_id": e.value}
                    ],
                }
            )
            continue
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{sid}",
                "created": ts,
                "modified": ts,
                "name": f"{_LABELS[e.kind]} {defang(e.kind, e.value)}",
                "indicator_types": ["malicious-activity"],
                "pattern": f"[{_PATTERN[e.kind]} = {_stix_string(e.value)}]",
                "pattern_type": "stix",
                "valid_from": ts,
                "labels": [f"seen-{e.count}x"],
            }
        )
    content = name + "".join(sorted(str(o["id"]) for o in objects))
    bundle = {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid5(STIX_NAMESPACE, content)}",
        "objects": objects,
    }
    return json.dumps(bundle, indent=2, ensure_ascii=False) + "\n"
