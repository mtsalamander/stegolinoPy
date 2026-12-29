# Security Policy

Last updated: 2026-12-29 19:26

## Scope

stegolinopy is a network scanner. Reports that are especially welcome:

- **Scan-restriction bypass** — any way a scan reaches a target the policy
  should block (the default `private` mode, or user-configured deny lists).
- **Unsafe parsing of untrusted input** — exported/imported JSON reports,
  libpcap files (`--analyze-pcap`, GUI Import PCAP), TLS certificate DER
  decoding, and banner/protocol responses from scanned hosts. The parsers
  are pure Python, so the realistic risks are resource amplification and
  unexpected exceptions rather than memory corruption.
- **Information disclosure** — anything that leaks the `NVD_API_KEY` or
  other user data (logs, exports, error messages).
- **GUI/export injection** — hostile finding text (e.g. from a scanned
  host) rendered in the GUI or written to CSV/HTML exports.

## Reporting a vulnerability

Please do not open a public issue for an unfixed vulnerability. Use GitHub
private vulnerability reporting on the repository:
https://github.com/mtsalamander/stegolinoPy/security/policy (the "Report a
vulnerability" button). If that button is not available, open a minimal
public issue describing only the class of problem — no reproduction details
— and I will follow up privately.

This is a personal project: expect a best-effort response, typically within
a week.

## What happens next

1. I reproduce and assess the report.
2. A fix lands on `main` with a regression test; the CHANGELOG records it.
3. You are credited in the release notes unless you prefer otherwise.
4. Disclosure is coordinated once the fix is published.

## Out of scope

- Issues in third-party dependencies (report them upstream).
- Findings that require physical access or an already-compromised host.
- Scanning targets without authorization. The restriction policy exists to
  keep scans on networks you own; using this tool against systems you do
  not control is your responsibility, not a software defect.

## Supported versions

| Version | Supported |
|---------|-----------|
| 0.3.x   | yes       |
| < 0.3   | no        |