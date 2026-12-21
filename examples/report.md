# Incident summary: "Ledger Moth" phishing campaign (fictional)

> Every indicator in this file is invented for the demo. Addresses are from the
> documentation ranges (RFC 5737 / RFC 3849); the domains and hashes are made up,
> except the MD5 of the harmless EICAR test file.

Initial access came from e-mails sent by billing[@]invoice-portal-7f3a9[.]top
with a link to hxxps://login-micros0ft-7f3a9[.]top/owa/auth.php. The lure
exploited CVE-2023-4966 on the VPN appliance (technique T1190), then the actor
used valid accounts (T1078).

The second stage was downloaded from hxxp://198.51.100[.]23:8080/s2.bin and
beaconed to 203.0.113.77 and 2001:db8:dead:beef::77 every 60 seconds.
Persistence used a scheduled task (T1053.005).

| Artifact | SHA-256 |
|---|---|
| s2.bin | 5f2b5c6e1a8d4b7c9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d |
| EICAR test file | MD5 44d88612fea8a8f36de82e1278abb02f |

Noise a naive extractor would report: analysts ran triage.py and collect.sh,
the agent was v2.0.1.3, firmware 4.4.4.4, internal pivot via 10.20.30.40, and
the vendor advisory at https://learn.microsoft.com/security. Timestamps such as
10:30:00 and the file appendix.pdf are not indicators either.
