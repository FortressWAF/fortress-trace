// File: internal/engine/builtin_rules.go
package engine

import (
	"errors"
	"fmt"

	"gopkg.in/yaml.v3"
)

var builtinRuleYAMLs = []string{
	bruteForceRules,
	privilegeEscalationRules,
	suspiciousNginxRules,
	logTamperingRules,
	lateralMovementRules,
}

const bruteForceRules = `rules:
  - id: SSH-BRUTE-001
    name: SSH brute force detected
    description: Multiple failed SSH login attempts from the same source IP within a short window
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
  - id: SSH-BRUTE-002
    name: SSH username enumeration
    description: Multiple invalid user SSH attempts from the same source IP within a short window
    severity: medium
    tags: [T1110.003]
    sources: [auth]
    aggregation:
      group_by: source_ip
      threshold: 10
      window: 5m
    logic: AND
    conditions:
      - field: ssh_event
        operator: equals
        value: invalid_user
  - id: SSH-BRUTE-003
    name: SSH successful login after brute force
    description: A successful SSH login from a source IP that was previously observed performing failed login attempts
    severity: critical
    tags: [T1110, T1078]
    sources: [auth]
    logic: AND
    conditions:
      - field: ssh_event
        operator: equals
        value: accepted
`

const privilegeEscalationRules = `rules:
  - id: PRIV-ESC-001
    name: sudo denied
    description: A user was denied sudo access, may indicate unprivileged escalation attempt
    severity: medium
    tags: [T1548.003]
    sources: [auth]
    logic: AND
    conditions:
      - field: sudo_result
        operator: equals
        value: denied
  - id: PRIV-ESC-002
    name: su to root
    description: A user switched to the root account using su
    severity: medium
    tags: [T1548]
    sources: [auth]
    logic: AND
    conditions:
      - field: su_to_user
        operator: equals
        value: root
  - id: PRIV-ESC-003
    name: new user account created
    description: A new local user account was added to the system
    severity: high
    tags: [T1136.001]
    sources: [auth]
    logic: AND
    conditions:
      - field: useradd_username
        operator: exists
        value: ""
  - id: PRIV-ESC-004
    name: new user with sudo access
    description: A new user was created and added to a sudoers group
    severity: critical
    tags: [T1136.001, T1548.003]
    sources: [auth]
    logic: AND
    conditions:
      - field: useradd_username
        operator: exists
        value: ""
      - field: message
        operator: contains
        value: sudo
`

const suspiciousNginxRules = `rules:
  - id: NGINX-SCAN-001
    name: web scanner user-agent detected
    description: Request from known web vulnerability scanner
    severity: medium
    tags: [T1595.002]
    sources: [nginx_access]
    logic: OR
    conditions:
      - field: user_agent
        operator: matches_regex
        value: (?i)(nikto|sqlmap|nessus|nuclei|masscan|zgrab|acunetix|netsparker|wpscan|openvas|gobuster|dirbuster|burpsuite|w3af|whatweb|hydra|medusa)
      - field: user_agent
        operator: contains
        value: Nmap Scripting Engine
  - id: NGINX-INJECT-001
    name: SQL injection attempt in URI
    description: URI contains SQL injection patterns
    severity: high
    tags: [T1190]
    sources: [nginx_access]
    logic: OR
    conditions:
      - field: uri
        operator: matches_regex
        value: (?i)(union\s+select|1\s*=\s*1|sleep\s*\(|benchmark\s*\(|waitfor\s+delay|pg_sleep|convert\(|char\(|exec\s*\()|(\bselect\b.*\bfrom\b)|(\bdrop\b.*\btable\b)|(\binsert\b.*\binto\b)|(\bdelete\b.*\bfrom\b)
  - id: NGINX-INJECT-002
    name: path traversal attempt
    description: URI contains path traversal sequences
    severity: high
    tags: [T1083]
    sources: [nginx_access]
    logic: OR
    conditions:
      - field: uri
        operator: contains
        value: ../
      - field: uri
        operator: contains
        value: ..%2F
      - field: uri
        operator: contains
        value: ..%5C
      - field: uri
        operator: contains
        value: ..%252F
      - field: uri
        operator: contains
        value: %2e%2e%2f
      - field: uri
        operator: contains
        value: %2e%2e/
  - id: NGINX-5XX-001
    name: server error flood
    description: Multiple HTTP 5xx responses from same remote address
    severity: medium
    tags: [T1499]
    sources: [nginx_access]
    aggregation:
      group_by: remote_addr
      threshold: 20
      window: 10m
    logic: AND
    conditions:
      - field: status_code
        operator: matches_regex
        value: ^5\d\d$
  - id: NGINX-UNUSUAL-METHOD-001
    name: unusual HTTP method
    description: HTTP request used non-standard method
    severity: low
    tags: [T1071.001]
    sources: [nginx_access]
    logic: AND
    conditions:
      - field: method_anomalous
        operator: equals
        value: "true"
`

const logTamperingRules = `rules:
  - id: TAMPER-001
    name: log service stopped
    description: System logging service was stopped or killed
    severity: critical
    tags: [T1070.002]
    sources: [syslog]
    logic: AND
    conditions:
      - field: message
        operator: matches_regex
        value: (?i)(rsyslog|syslogd|syslog-ng).*?(stopped|killed|exiting|shutdown|terminated)
  - id: TAMPER-002
    name: event log cleared
    description: Windows event log was cleared
    severity: critical
    tags: [T1070.001]
    sources: [syslog]
    logic: OR
    conditions:
      - field: program
        operator: contains
        value: wevtmgmt
      - field: program
        operator: contains
        value: wevtutil
      - field: message
        operator: contains
        value: cleared
  - id: TAMPER-003
    name: suspicious cron modification
    description: Cron job file was modified or replaced
    severity: high
    tags: [T1053.003]
    sources: [syslog]
    logic: AND
    conditions:
      - field: program
        operator: equals
        value: cron
      - field: message
        operator: matches_regex
        value: (?i)(REPLACE|NEW|INSTALL|MODIFY)
`

const lateralMovementRules = `rules:
  - id: LAT-MOV-001
    name: SSH key login after password failures
    description: SSH public key authentication accepted, correlate with SSH-BRUTE-001
    severity: medium
    tags: [T1021.004]
    sources: [auth]
    logic: AND
    conditions:
      - field: ssh_event
        operator: equals
        value: accepted
      - field: auth_method
        operator: equals
        value: publickey
  - id: LAT-MOV-002
    name: SSH login from remote source
    description: Baseline SSH access monitoring
    severity: info
    tags: [T1021.004]
    sources: [auth]
    logic: AND
    conditions:
      - field: ssh_event
        operator: equals
        value: accepted
      - field: source_ip
        operator: exists
        value: ""
  - id: LAT-MOV-003
    name: SSH login spread across systems
    description: Multiple SSH logins from same source IP, potential lateral movement
    severity: high
    tags: [T1021.004, T1570]
    sources: [auth]
    aggregation:
      group_by: source_ip
      threshold: 3
      window: 30m
    logic: AND
    conditions:
      - field: ssh_event
        operator: equals
        value: accepted
`

func LoadBuiltinRules() ([]*Rule, error) {
	var all []*Rule
	ids := map[string]string{}
	var errs []error

	for i, data := range builtinRuleYAMLs {
		var rf ruleFile
		if err := yaml.Unmarshal([]byte(data), &rf); err != nil {
			errs = append(errs, fmt.Errorf("builtin rule file %d: %w", i, err))
			continue
		}
		for j := range rf.Rules {
			r := &rf.Rules[j]
			if err := validateRule(r); err != nil {
				errs = append(errs, fmt.Errorf("builtin rule %q: %w", r.ID, err))
				continue
			}
			if r.Logic == "" {
				r.Logic = LogicAND
			}
			if existing, ok := ids[r.ID]; ok {
				errs = append(errs, fmt.Errorf("%w: builtin rule %s (conflict in %s)", ErrRuleIDConflict, r.ID, existing))
				continue
			}
			ids[r.ID] = fmt.Sprintf("builtin:%d", i)
			all = append(all, r)
		}
	}

	if len(errs) > 0 {
		return all, fmt.Errorf("loading builtin rules: %w", errors.Join(errs...))
	}
	return all, nil
}
