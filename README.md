# fortress-trace

Multi-source log file analysis with MITRE ATT&CK detection mapping. Runs entirely offline with no network dependencies.

Parses syslog (RFC 3164, RFC 5424), auth.log, nginx access and error logs, and Windows Event Log (EVTX) files in a single pass. Detects security-relevant patterns and adversary techniques using a YAML-based rule engine with configurable aggregation windows.

---

## Features

- **Multi-format parsing**: syslog (RFC 3164, RFC 5424), auth.log, nginx access and error logs, Windows EVTX
- **MITRE ATT&CK tagging**: each finding is mapped to a technique ID and tactic
- **Aggregation rules**: detect brute force, scanning, and error floods over configurable time windows with threshold triggers
- **Offline operation**: zero network calls, no telemetry, no update checks, no phone-home
- **Single binary**: no runtime dependencies. Cross-compiles to Linux (amd64, arm64), macOS (amd64, arm64), and Windows (amd64)
- **Output formats**: colorized terminal, JSON (single array per file), and CSV

---

## Installation

Download a pre-built binary from the [releases page], or build from source (Go 1.22+):

```
git clone https://github.com/fortress-trace/fortress-trace
cd fortress-trace
make build
./bin/fortress-trace version
```

---

## Quick Start

Scan a single log file:

```
fortress-trace scan /var/log/auth.log
```

Scan multiple sources and filter by severity:

```
fortress-trace scan --severity high /var/log/auth.log /var/log/nginx/access.log
```

Scan a directory and write findings as JSON:

```
fortress-trace scan --output json /var/log/ > findings.json
```

Load a custom rule directory alongside built-in rules:

```
fortress-trace scan --rules ./my-rules/ /var/log/auth.log
```

List all loaded rules with their severity and MITRE ATT&CK mapping:

```
fortress-trace rules list
```

---

## Rule Format

Rules are YAML files. A single file can define multiple rules:

```yaml
id: SSH-BRUTE-001
name: SSH brute force detected
description: Multiple failed SSH login attempts from the same source IP
severity: high
tags: [T1110, T1110.001]
sources: [auth]
aggregation:
  group_by: source_ip
  threshold: 5
  window: 2m
logic: AND
conditions:
  - field: ssh_event
    operator: equals
    value: failed
```

Rules support the following condition operators:

| Operator | Behavior |
|---|---|
| `equals` | Exact string match |
| `contains` | Substring match |
| `regex` | Go regexp.MatchString |
| `exists` | Field is present |

Aggregation rules combine matching events into a single finding when the threshold is reached within the configured time window. The `group_by` field controls which dimension is counted (typically `source_ip`, `user`, or `host`).

---

## Output Formats

### Terminal (default)

Colorized output with per-line severity indicators and a summary table showing file totals, severity distribution, and MITRE technique coverage counts.

### JSON

Writes a JSON array containing all matched findings. Suitable for programmatic consumption:

```
fortress-trace scan --output json /var/log/ | jq '[.[] | select(.severity == "critical")]'
```

### CSV

One row per finding. Columns: timestamp, severity, rule ID, rule name, source IP, user, source file, and raw log line.

---

## Exit Codes

| Code | Condition |
|---|---|
| 0 | Scan completed, no critical findings |
| 1 | Fatal error — scan could not proceed |
| 2 | Scan completed, at least one critical finding |

---

## Built-in Detection Rules

| Rule ID | Description | Severity | ATT&CK |
|---|---|---|---|
| SSH-BRUTE-001 | SSH brute force (5 failures / 2 min) | High | T1110 |
| SSH-BRUTE-002 | SSH username enumeration | Medium | T1110.003 |
| PRIV-ESC-001 | sudo denied | Medium | T1548.003 |
| PRIV-ESC-003 | New local user created | High | T1136.001 |
| NGINX-INJECT-001 | SQL injection attempt in URI | High | T1190 |
| NGINX-INJECT-002 | Path traversal attempt | High | T1083 |
| NGINX-SCAN-001 | Web scanner user-agent detected | Medium | T1595.002 |
| TAMPER-001 | Log service stopped | Critical | T1070.002 |
| LAT-MOV-001 | SSH key login after password failures | Medium | T1021.004 |

---

## Building

| Command | Artifacts |
|---|---|
| `make build` | `./bin/fortress-trace` (current platform) |
| `make cross` | All three platform binaries (Linux, macOS, Windows) |
| `make test` | Run all tests with the Go race detector |
| `make lint` | Run `go vet` |

---

## License

MIT
