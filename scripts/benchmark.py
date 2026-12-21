"""Precision and recall on a labelled synthetic corpus of report sentences.

Each line is a sentence from a made-up threat report with known indicators
injected, half of them defanged, surrounded by the things that trip naive
extractors: file names whose extension is a real TLD, version strings, times,
decimals, code, private addresses and vendor links. Nothing here is a real
indicator; addresses are random and domains are invented.

    python scripts/benchmark.py --lines 5000
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import random
import string
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from iocsift.collect import collect
from iocsift.extract import Kind, defang

WORDS = [
    "update",
    "cdn",
    "secure",
    "login",
    "portal",
    "verify",
    "account",
    "mail",
    "billing",
    "invoice",
    "sync",
    "api",
    "cloud",
    "data",
]
TLDS = [
    "com",
    "net",
    "org",
    "top",
    "xyz",
    "info",
    "ru",
    "cn",
    "su",
    "io",
    "online",
    "site",
    "click",
]
NOISE = [
    "Analysts ran stage2.py and cleanup.sh on the host.",
    "The sample was packed with UPX 4.2.1 and built 10.0.19045.",
    "Activity peaked at 10:30:00 and again at 23:59:59.",
    "Entropy of the section was 7.8 out of 8.0.",
    "See the attached appendix.pdf, iocs.xlsx and notes.docx.",
    "The loader calls std::string and std::vector internally.",
    "Internal pivot to 10.20.30.40 and 192.168.1.15 was observed.",
    "Vendor guidance: https://learn.microsoft.com/security and https://attack.mitre.org.",
    "Config stored in settings.json, then archived as backup.zip.",
    "Ratio of failed to successful logins was 3.14 over 1.5 hours.",
    "Placeholder hash 00000000000000000000000000000000 was ignored.",
    "Module main.rs and app.ts were found in the repository.",
    # Harder: shapes that look like indicators to a regex.
    "Built with Node.js and ASP.NET, e.g. the admin panel.",
    "Agent v2.0.1.3 and driver 6.1.7601.17514 were installed.",
    "Firmware 4.4.4.4 shipped with the router.",
    "The scheduled task ran every 1.5.2024-style date.",
    "OID 1.3.6.1.4.1.311 appeared in the certificate.",
    "Python 3.11.4 and OpenSSL 3.0.2 were present.",
]


def _ip(rng: random.Random) -> str:
    while True:
        ip = ipaddress.IPv4Address(rng.getrandbits(32))
        if ip.is_global and not ip.is_multicast:
            return str(ip)


def _domain(rng: random.Random) -> str:
    return f"{rng.choice(WORDS)}-{rng.choice(WORDS)}{rng.randint(1, 99)}.{rng.choice(TLDS)}"


def _hex(rng: random.Random, n: int) -> str:
    return "".join(rng.choice("0123456789abcdef") for _ in range(n))


def build(lines: int, seed: int) -> tuple[list[str], set[tuple[str, str]]]:
    rng = random.Random(seed)
    text: list[str] = []
    truth: set[tuple[str, str]] = set()
    for _ in range(lines):
        if rng.random() < 0.45:
            text.append(rng.choice(NOISE))
            continue
        kind = rng.choice(
            ["ip", "domain", "url", "email", "md5", "sha1", "sha256", "cve", "attack"]
        )
        safe = rng.random() < 0.5
        if kind == "ip":
            v = _ip(rng)
            truth.add(("ipv4", v))
            shown = defang(Kind.IPV4, v) if safe else v
            text.append(
                rng.choice(
                    [
                        f"Beaconing to {shown} on port 443 was observed.",
                        f"C2 lived at {shown}.",
                        f"C2 at {shown}:8443 answered.",
                        f"(C2: {shown})",
                    ]
                )
            )
        elif kind == "domain":
            v = _domain(rng)
            truth.add(("domain", v))
            shown_d = defang(Kind.DOMAIN, v) if safe else v
            text.append(
                rng.choice(
                    [
                        f"The implant resolved {shown_d} every 60 seconds.",
                        f"Traffic to {shown_d.upper()} spiked.",
                        f"DNS queries for {shown_d}.",
                    ]
                )
            )
        elif kind == "url":
            host = _domain(rng)
            v = f"https://{host}/{rng.choice(WORDS)}/{_hex(rng, 6)}.php"
            truth |= {("url", v), ("domain", host)}
            shown_url = defang(Kind.URL, v) if safe else v
            text.append(
                rng.choice(
                    [
                        f"Payload fetched from {shown_url}.",
                        f"See [the dropper]({shown_url}) for details.",
                        f"(download: {shown_url})",
                    ]
                )
            )
        elif kind == "email":
            host = _domain(rng)
            v = f"{rng.choice(WORDS)}.{''.join(rng.choice(string.ascii_lowercase) for _ in range(5))}@{host}"
            truth |= {("email", v), ("domain", host)}
            text.append(f"Lures were sent from {defang(Kind.EMAIL, v) if safe else v} to finance.")
        elif kind in ("md5", "sha1", "sha256"):
            v = _hex(rng, {"md5": 32, "sha1": 40, "sha256": 64}[kind])
            truth.add((kind, v))
            text.append(f"Dropper hash ({kind}): {v}")
        elif kind == "cve":
            v = f"CVE-{rng.randint(2014, 2026)}-{rng.randint(1000, 49999)}"
            truth.add(("cve", v))
            text.append(f"Initial access exploited {v} on the edge device.")
        else:
            v = f"T{rng.randint(1001, 1659)}" + (
                f".{rng.randint(1, 12):03d}" if rng.random() < 0.5 else ""
            )
            truth.add(("attack-technique", v))
            text.append(f"Behaviour maps to technique {v}.")
    return text, truth


def run(lines: int = 5000, seed: int = 7) -> dict[str, object]:
    text, truth = build(lines, seed)
    result = collect([("corpus", "\n".join(text))])
    got = {(e.kind.value, e.value) for e in result.entries}
    tp = len(got & truth)
    fp = sorted(got - truth)
    fn = sorted(truth - got)
    return {
        "lines": lines,
        "indicators": len(truth),
        "true_positives": tp,
        "false_positives": len(fp),
        "false_negatives": len(fn),
        "precision": round(tp / (tp + len(fp)), 4) if got else 1.0,
        "recall": round(tp / len(truth), 4) if truth else 1.0,
        "false_positive_examples": fp[:10],
        "false_negative_examples": fn[:10],
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--lines", type=int, default=5000)
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    result = run(args.lines, args.seed)
    if args.json:
        print(json.dumps(result, indent=2))
        return
    print(f"{result['lines']} lines, {result['indicators']} injected indicators")
    print(
        f"precision {result['precision']:.4f}  recall {result['recall']:.4f}  "
        f"(false positives {result['false_positives']}, false negatives {result['false_negatives']})"
    )
    for label in ("false_positive_examples", "false_negative_examples"):
        for example in result[label]:  # type: ignore[union-attr]
            print(f"  {label.split('_')[0]} {label.split('_')[1]}: {example}")


if __name__ == "__main__":
    main()
