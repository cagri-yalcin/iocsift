# Changelog

## [0.1.0] - 2026-12-21

First release.

- Extracts URLs, domains, IPv4/IPv6 (with scope), e-mail addresses, MD5/SHA-1/SHA-256/SHA-512,
  CVE ids and ATT&CK technique ids from text, Markdown, logs and HTML (link targets included)
- Understands defanged input; defanged output by default, `--refang` for live values
- Validation: parsed addresses, version-context guard, file-extension TLDs, vendor allow-list
- Text, JSON, CSV (formula-safe) and STIX 2.1 (escaped patterns, UUIDv5 ids, reproducible with `--created`)
- Labelled benchmark (`scripts/benchmark.py`); its first run found four bugs, all fixed
