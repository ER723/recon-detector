# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
uses [Semantic Versioning](https://semver.org/).

## [1.0.2] - 2027-01-02

### Packaging
- Published to PyPI (`pip install recon-detector`) with trusted publishing; no stored tokens.

## [1.0.1] - 2027-01-02

### Security and CI
- Release assets are now signed with Sigstore (keyless) and published with a `.sigstore.json` bundle.
- Added a Bandit security-lint workflow and a `make security` target.
- Raised test coverage to about 95% with packet-level tests.
- Branch protection on `main`: pull requests and passing checks are required.

## [1.0.0] - 2026-12-31

First tagged release.

### Detection
- Vertical scans (many ports on one host), tracked separately for TCP and UDP.
- Horizontal scans (one source touching many hosts) over TCP or UDP.
- Slow and stealthy scans, caught by a second, longer sliding window.
- ICMP ping sweeps and ARP scans.
- Per-source alert cooldown, periodic cleanup and heartbeat logging.

### Output and integration
- JSON alerts with a severity field, written to a log file and stdout.
- OSSEC HIDS decoder and rules, plus a hardened systemd service
  and logrotate config under `deploy/`.
- Live-tested against real Nmap traffic from a Kali VM; results and the
  Tier-1 escalation process are documented in `README.md` and `docs/`.

### Quality and security
- Automated tests (pytest), Ruff linting and mypy type checking in CI.
- Static analysis (CodeQL, Semgrep), secret scanning (Gitleaks) and a
  bounded fuzzing job for the config loader.
- Dependabot updates; all dependencies are hash-pinned and every GitHub
  Action is pinned to a commit SHA.
- `--config` now accepts only a small, regular `.yaml` or `.yml` file, and
  malformed or non-mapping YAML exits with a clear message instead of a
  traceback.

### Security fixes
- No publicly known vulnerabilities (CVE or similar) in the project's own
  code were fixed in this release.
