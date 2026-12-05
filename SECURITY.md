# Security Policy

## Supported Versions

Security fixes are applied to the latest `main` branch of `sovereign-security-tools`.

| Version | Supported |
| ------- | --------- |
| `main` (latest) | :white_check_mark: |
| Older commits / snapshots | :x: |

## Reporting a Vulnerability

If you discover a security vulnerability in any script, scanner, or workflow in this repository, **please do not open a public GitHub issue**.

Instead, report it privately via GitHub Security Advisories:

- **Private Advisory Form:** https://github.com/Ethan-da-Tech-Wizard/sovereign-security-tools/security/advisories/new

Please include:
1. A clear description of the vulnerability and affected file(s).
2. Steps to reproduce or a minimal proof of concept.
3. Any suggested remediation or mitigation, if known.

## Response Timeline

- **Acknowledgment:** Within 72 hours.
- **Triage & Assessment:** Within 7 days.
- **Remediation:** Validated fixes are released on `main` as promptly as possible, with credit to the reporter upon request.

## Scope & Design Guarantees

- All tools in `scripts/` use the Python 3 standard library only (zero third-party runtime dependencies).
- Scripts are designed to run locally without external telemetry or secret exfiltration (except `space_weather_telemetry.py`, which performs a read-only HTTPS GET to the public NOAA SWPC API with bounded response reads and offline fallback).
- Strict socket/HTTP timeouts, TCP port bounds validation, atomic file writes with symlink checks, and zero `shell=True`, `eval()`, `exec()`, or `pickle` usage.
