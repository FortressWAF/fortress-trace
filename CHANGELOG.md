# Changelog

All notable changes to fortress-trace are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.1.0] — Unreleased

### Added

- **Multi-source log parsing**: support for syslog (RFC 3164, RFC 5424), auth.log, nginx access and error logs, and Windows EVTX. Each format uses a format-specific parser with regex- and timestamp-based extraction.
- **Rule engine**: YAML-defined detection rules with AND/OR condition logic, per-rule MITRE ATT&CK tagging, and sliding-window aggregation for multi-event patterns (e.g. brute force, port scanning).
- **Built-in detection rules**: 15 rules covering SSH brute force, privilege escalation, web injection, log tampering, and lateral movement. See `README.md` for the full list and associated MITRE ATT&CK techniques.
- **Output formatters**: terminal output with severity-colored indicators, JSON for programmatic consumption, and CSV for spreadsheet import. Output filtering by minimum severity level.
- **Concurrent processing**: per-file worker pool with configurable concurrency. File processing order is deterministic; finding output order matches log chronology within each file.
- **Input validation**: path traversal and symlink escape prevention. Rejects files exceeding 10 GB and individual lines exceeding 1 MB.
- **Cross-platform builds**: single-binary compilation for Linux (amd64, arm64), macOS (amd64, arm64), and Windows (amd64). No runtime dependencies.
