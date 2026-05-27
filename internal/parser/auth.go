// File: internal/parser/auth.go
package parser

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/fortress-trace/fortress-trace/internal/timeline"
)

var (
	reAccepted = regexp.MustCompile(`Accepted\s+(password|publickey|keyboard-interactive|gssapi-with-mic|hostbased)\s+for\s+(\S+)\s+from\s+(\S+)\s+port\s+(\d+)\s+ssh2(?:\s*:\s*(.+))?`)

	reFailed = regexp.MustCompile(`Failed\s+(password|publickey|keyboard-interactive)\s+for\s+(\S+)\s+from\s+(\S+)\s+port\s+(\d+)\s+ssh2`)

	reInvalidUser = regexp.MustCompile(`Invalid\s+user\s+(\S+)\s+from\s+(\S+)\s+port\s+(\d+)`)

	reDisconnect = regexp.MustCompile(`Received\s+disconnect\s+from\s+(\S+):\s*\d+:\s*(.*)`)

	reConnectionClosed = regexp.MustCompile(`Connection\s+closed\s+by\s+(\S+)\s+port\s+(\d+)`)

	reSudo = regexp.MustCompile(`sudo:\s+(\S+)\s+:.*?(?:command=(.+)|TTY=(\S+)\s+PWD=(.+)\s+USER=(\S+)\s+COMMAND=(.+))`)

	reSudoDenied = regexp.MustCompile(`sudo:\s+(\S+)\s+:.*?user NOT in sudoers`)

	reSudoAllowed = regexp.MustCompile(`sudo:\s+(\S+)\s+:.*?COMMAND=(.*)`)

	reSu = regexp.MustCompile(`su:\s+\(to\s+(\S+)\)\s+(\S+)\s+on\s+\S+`)

	reSuFailed = regexp.MustCompile(`su:\s+pam_authenticate:\s+Authentication\s+failure`)

	rePam = regexp.MustCompile(`pam_(\w+)\((\w+):.*?\):\s+(.*)`)

	rePamAuthFailure = regexp.MustCompile(`pam_unix\((\w+):auth\):\s+authentication\s+failure;\s+logname=\S*\s+uid=\d+\s+euid=\d+\s+tty=\S+\s+ruser=\S*\s+rhost=(\S+)\s+user=(\S+)`)

	reUserAdd = regexp.MustCompile(`useradd\[(\d+)\]:\s+new\s+user:\s+name=([^,]+).*?UID=(\d+).*?GID=(\d+)`)

	reUserDel = regexp.MustCompile(`userdel\[(\d+)\]:\s+delete\s+user\s+'([^']+)'`)

	reGroupAdd = regexp.MustCompile(`groupadd\[(\d+)\]:\s+new\s+group:\s+name=(\S+),.*?GID=(\d+)`)

	reSSHKeyFingerprint = regexp.MustCompile(`Found\s+key\s+(\S+)\s+in\s+(\S+):\d+\s+for\s+(\S+)`)

	reAuthMessage = regexp.MustCompile(`^\S+\s+\d+\s+\d{2}:\d{2}:\d{2}\s+\S+\s+\S+(?:\[\d+\])?:\s+(.*)$`)
)

type authParser struct{}

func init() {
	Register(&authParser{})
}

func (p *authParser) Name() string { return "auth" }

func (p *authParser) CanParse(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	return base == "auth.log" || base == "secure" || strings.Contains(base, "auth.log") || strings.Contains(base, "authlog")
}

func (p *authParser) Parse(ctx context.Context, path string, out chan<- *timeline.Event, errs chan<- error) {
	defer func() {
		if r := recover(); r != nil {
			errs <- fmt.Errorf("parser panic (this is a bug, please report): %v", r)
		}
	}()
	defer close(out)
	defer close(errs)

	var tz *time.Location
	if v := ctx.Value("timezone"); v != nil {
		if s, ok := v.(string); ok {
			var err error
			tz, err = time.LoadLocation(s)
			if err != nil {
				tz = time.UTC
			}
		}
	}
	if tz == nil {
		tz = time.UTC
	}

	err := OpenAndScan(ctx, path, func(line string, _ int) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		e := parseAuthLine(line, tz)
		if e != nil {
			out <- e
		}
		return nil
	})
	if err != nil && err != context.Canceled {
		errs <- fmt.Errorf("auth parse %s: %w", path, err)
	}
}

func parseAuthLine(line string, tz *time.Location) *timeline.Event {
	ts := extractAuthTimestamp(line, tz)
	fields := map[string]string{}

	if m := reAccepted.FindStringSubmatch(line); m != nil {
		fields["ssh_event"] = "accepted"
		fields["auth_method"] = m[1]
		fields["username"] = m[2]
		fields["source_ip"] = m[3]
		fields["source_port"] = m[4]
		if ip := net.ParseIP(m[3]); ip == nil {
			fields["source_ip_invalid"] = "true"
			fields["source_ip_raw"] = m[3]
		}
		if m[5] != "" {
			fields["ssh_key_fingerprint"] = m[5]
		}
	} else if m := reFailed.FindStringSubmatch(line); m != nil {
		fields["ssh_event"] = "failed"
		fields["auth_method"] = m[1]
		fields["username"] = m[2]
		fields["source_ip"] = m[3]
		fields["source_port"] = m[4]
		if ip := net.ParseIP(m[3]); ip == nil {
			fields["source_ip_invalid"] = "true"
			fields["source_ip_raw"] = m[3]
		}
	} else if m := reInvalidUser.FindStringSubmatch(line); m != nil {
		fields["ssh_event"] = "invalid_user"
		fields["username"] = m[1]
		fields["source_ip"] = m[2]
		fields["source_port"] = m[3]
	} else if m := reDisconnect.FindStringSubmatch(line); m != nil {
		fields["ssh_event"] = "disconnect"
		fields["source_ip"] = m[1]
		fields["message"] = m[2]
	} else if m := reConnectionClosed.FindStringSubmatch(line); m != nil {
		fields["ssh_event"] = "connection_closed"
		fields["source_ip"] = m[1]
		fields["source_port"] = m[2]
	} else if m := reSudoDenied.FindStringSubmatch(line); m != nil {
		fields["sudo_user"] = m[1]
		fields["sudo_result"] = "denied"
	} else if m := reSudoAllowed.FindStringSubmatch(line); m != nil {
		fields["sudo_user"] = m[1]
		fields["sudo_command"] = m[2]
		fields["sudo_result"] = "allowed"
	} else if m := reSu.FindStringSubmatch(line); m != nil {
		fields["su_result"] = "success"
		fields["su_to_user"] = m[1]
		fields["su_from_user"] = m[2]
	} else if reSuFailed.MatchString(line) {
		fields["su_result"] = "denied"
	} else if m := rePamAuthFailure.FindStringSubmatch(line); m != nil {
		fields["pam_module"] = "pam_unix"
		fields["pam_result"] = "failure"
		fields["source_ip"] = m[2]
		fields["username"] = m[3]
	} else if m := rePam.FindStringSubmatch(line); m != nil {
		fields["pam_module"] = "pam_" + m[1]
		fields["pam_result"] = m[3]
	} else if m := reUserAdd.FindStringSubmatch(line); m != nil {
		fields["useradd_username"] = m[2]
		fields["useradd_uid"] = m[3]
		fields["useradd_gid"] = m[4]
	} else if m := reUserDel.FindStringSubmatch(line); m != nil {
		fields["userdel_username"] = m[2]
	} else if m := reGroupAdd.FindStringSubmatch(line); m != nil {
		fields["groupadd_groupname"] = m[2]
	} else {
		return nil
	}

	if _, hasMsg := fields["message"]; !hasMsg {
		if m := reAuthMessage.FindStringSubmatch(line); m != nil {
			fields["message"] = m[1]
		}
	}

	e := timeline.NewEvent(ts, timeline.SourceAuth, line, fields)
	e.Source = timeline.SourceAuth
	return e
}

func extractAuthTimestamp(line string, tz *time.Location) time.Time {
	if len(line) < 15 {
		return time.Now().In(tz)
	}
	prefix := line[:15]
	layouts := []string{
		"Jan  2 15:04:05",
		"Jan 2 15:04:05",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, prefix); err == nil {
			year := time.Now().In(tz).Year()
			return time.Date(year, t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, tz).UTC()
		}
	}
	return time.Now().In(tz)
}
