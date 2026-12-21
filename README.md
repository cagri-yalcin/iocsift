<h1 align="center">🔎 IOCSift</h1>

<p align="center">
  <b>Pull indicators of compromise out of threat reports, logs and e-mails.</b><br>
  Understands defanged text. Validates instead of just matching. STIX 2.1, JSON, CSV. Zero dependencies.
</p>

<p align="center">
  <a href="https://github.com/cagri-yalcin/iocsift/actions/workflows/tests.yml"><img alt="Tests" src="https://img.shields.io/github/actions/workflow/status/cagri-yalcin/iocsift/tests.yml?branch=main&label=tests&logo=github"></a>
  <img alt="Python" src="https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white">
  <img alt="Dependencies" src="https://img.shields.io/badge/dependencies-none-success">
  <img alt="Output" src="https://img.shields.io/badge/output-STIX%202.1%20%7C%20JSON%20%7C%20CSV-informational">
  <img alt="License" src="https://img.shields.io/badge/license-MIT-blue">
</p>

<p align="center"><img src="docs/demo.png" alt="iocsift output for a fictional incident report: URLs, domains, IPs with their scope, an e-mail address, hashes, a CVE and ATT&CK techniques, all defanged" width="860"></p>

---

A threat report is written for people: indicators are defanged so nobody clicks
them (`hxxps://evil[.]top`, `billing[@]evil[.]top`), and they sit between file
names, version numbers and vendor links. IOCSift turns that into a clean list a
SIEM, a block list or a threat-intel platform can take:

```bash
iocsift examples/report.md                      # defanged list, safe to paste into a ticket
iocsift examples/report.md -f stix -o iocs.json # STIX 2.1 bundle for OpenCTI / MISP
iocsift --type ipv4 --type domain --refang < mail.eml   # live values for a block list
```

[`examples/report.md`](examples/report.md) is a fictional incident write-up. Its
"noise" paragraph is what a naive regex reports and IOCSift does not:
`triage.py`, `collect.sh` (real TLDs `.py` and `.sh`), `v2.0.1.3` and
`firmware 4.4.4.4` (they parse as IPv4), `10:30:00` (parses as IPv6 in some
tools), `appendix.pdf`, and the Microsoft advisory link.

## What it extracts

| Type | Notes |
|---|---|
| URL | `http`, `https`, `ftp`; the host is also reported as a domain or IP |
| Domain | validated labels; TLD must be a country code or a known generic TLD |
| IPv4 / IPv6 | parsed with `ipaddress`; each carries a scope: public, private, loopback, link-local, documentation, reserved |
| E-mail | the sending domain is also reported |
| MD5, SHA-1, SHA-256, SHA-512 | exact length, not part of a longer hex string, not `000…0` |
| CVE | normalised to `CVE-YYYY-NNNN` |
| ATT&CK technique | `T1059`, `T1059.001` |

Defanging understood on input: `hxxp`, `hXXps`, `fxp`, `[.]`, `(.)`, `{.}`,
`[dot]`, `[:]`, `[://]`, `[at]`, `[@]`, `\.`. Output is defanged by default;
`--refang` prints live values.

## Validation, not just matching

- **Addresses are parsed.** `999.1.1.1` is not an address. Private, loopback,
  link-local and documentation addresses are dropped unless
  `--include-private`, and the summary says how many.
- **Versions are not addresses.** A dotted quad right after `v`, `version`,
  `build`, `firmware`, `driver`, `agent` or `release` is skipped.
- **File names are not domains.** `.py`, `.sh`, `.rs`, `.md`, `.zip`, `.mov`
  and similar are real TLDs but in a report they are nearly always files. Such a
  name counts only when the writer defanged it (`loader[.]py`) or it is inside
  a URL.
- **Vendor noise is allow-listed.** Microsoft, Google, MITRE, GitHub, W3C,
  VirusTotal and the `example.*` domains are ignored by default (`--allow`,
  `--allow-file`, `--no-default-allow`).
- **HTML link targets count.** In an `.html` file the `href` of a phishing link
  is read, not just its visible text.

## Output is safe to open

- **STIX 2.1:** indicators with patterns, `vulnerability` objects for CVEs,
  `attack-pattern` objects for techniques. Ids are UUIDv5 of the value, so
  re-importing a bundle updates objects instead of duplicating them;
  `--created` makes the bundle byte-for-byte reproducible. Values are escaped
  inside patterns: a URL containing `'] OR [ipv4-addr:value = '0.0.0.0` stays
  one literal instead of becoming a second comparison (tested).
- **CSV:** `+1@evil-mail.ru` is a valid e-mail address and a spreadsheet
  formula. Cells starting with `= + - @` get a leading `'` (tested).
- **Text and JSON** are defanged unless `--refang`.

## Measured, honestly

`scripts/benchmark.py` builds a labelled corpus of report sentences with
indicators injected (half defanged; in parentheses, Markdown links, with ports,
upper-cased, at the end of a sentence) between sentences built to fool an
extractor: file names with TLD extensions, four-part versions, OIDs, times,
decimals, framework names, private addresses, vendor links.

```text
$ python scripts/benchmark.py --lines 5000
5000 lines, 3325 injected indicators
precision 1.0000  recall 1.0000  (false positives 0, false negatives 0)
```

**That is the ceiling of this corpus, not a claim about your reports**: the
sentences and the patterns were written by the same author. The benchmark's job
is to catch regressions. It has earned its place: once the harder sentences
were added, its first run scored precision 0.9991 / recall 0.9844 and showed four real bugs,
each fixed and pinned by a test:

| Bug | Cause |
|---|---|
| 52 addresses at the end of a sentence missed (`C2 lived at 45.33.32.156.`) | the "no dot after" guard also rejected a full stop |
| `Agent v2.0.1.3` reported as an IP | the guard before the address allowed a letter |
| `Firmware 4.4.4.4` reported as an IP | it *is* a valid public address; only the context says otherwise |
| `ASP.NET` reported as a domain | `.net` is a real TLD; now allow-listed with `VB.NET` and `ADO.NET` |

## Install and use

```bash
pip install git+https://github.com/cagri-yalcin/iocsift
iocsift report.pdf.txt mail.html notes.md        # several files, one deduplicated list
cat feed.log | iocsift -f json                   # stdin
iocsift report.md -f csv -o iocs.csv
```

| Option | |
|---|---|
| `-f text\|json\|csv\|stix` | output format |
| `-o FILE` | write to a file |
| `--refang` | live values instead of defanged |
| `--type TYPE` | only these types (repeatable) |
| `--include-private` | keep non-public addresses |
| `--allow GLOB`, `--allow-file F`, `--no-default-allow` | ignore lists |
| `--created ISO8601` | fixed STIX timestamp |

The same value found in several files or lines is one entry with a count, the
first line it was seen on, and the files it came from.

## Limitations

- Pattern-based: an indicator in a shape it does not know is missed.
- A bare name whose TLD is also a file extension (`update.py`, `eicar.com`) is a
  coin toss: `.py`-style names are skipped unless defanged; `.com` names are kept,
  so a file named `something.com` is reported as a domain.
- A dotted quad after a version word is skipped even if it really was an
  address in that sentence.
- PDF and Word files are not read directly; convert them to text first
  (`pdftotext report.pdf -`).
- Domains are syntactically valid, not resolved: IOCSift never contacts an
  indicator.

## Development

```bash
pip install -e ".[dev]"
pytest                    # 56 tests, 95 % line coverage
mypy && ruff check src tests scripts
python scripts/benchmark.py
```

CI runs on Ubuntu, Windows and macOS with Python 3.10 and 3.13, plus types,
lint, the 20,000-line benchmark, and a [LeakHound](https://github.com/cagri-yalcin/leakhound)
scan of the full git history.

Built with an AI coding agent; every claim above is backed by a test or a
command you can run.

## License

MIT
