// File: internal/parser/nginx_error.go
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

var reErrorLog = regexp.MustCompile(`^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})\s+\[(\w+)\]\s+(\d+)#(\d+):\s+\*?(\d+)?\s*(.*)$`)

type nginxErrorParser struct{}

func init() {
	Register(&nginxErrorParser{})
}

func (p *nginxErrorParser) Name() string { return "nginx_error" }

func (p *nginxErrorParser) CanParse(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	return strings.Contains(base, "error.log") || strings.Contains(base, "error_log")
}

func (p *nginxErrorParser) Parse(ctx context.Context, path string, out chan<- *timeline.Event, errs chan<- error) {
	defer func() {
		if r := recover(); r != nil {
			errs <- fmt.Errorf("parser panic (this is a bug, please report): %v", r)
		}
	}()
	defer close(out)
	defer close(errs)

	err := OpenAndScan(ctx, path, func(line string, _ int) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		e := parseErrorLine(line)
		if e != nil {
			e.RawLine = line
			out <- e
		}
		return nil
	})
	if err != nil && err != context.Canceled {
		errs <- fmt.Errorf("nginx_error parse %s: %w", path, err)
	}
}

func parseErrorLine(line string) *timeline.Event {
	m := reErrorLog.FindStringSubmatch(line)
	if m == nil {
		return nil
	}

	fields := make(map[string]string, 8)

	ts, err := time.Parse("2006/01/02 15:04:05", m[1])
	if err != nil {
		ts = time.Now().UTC()
	}

	fields["level"] = m[2]
	fields["pid"] = m[3]
	fields["tid"] = m[4]
	fields["cid"] = m[5]
	msg := m[6]

	fields["client_ip"] = extractFieldAfter(msg, "client:")
	if ip := fields["client_ip"]; ip != "" {
		if net.ParseIP(ip) == nil {
			fields["client_ip_invalid"] = "true"
		}
	}
	fields["server"] = extractField(msg, "server:", ",")
	fields["request"] = extractQuotedField(msg, `request: "`, `"`)
	fields["upstream"] = extractQuotedField(msg, `upstream: "`, `"`)
	fields["host"] = extractQuotedField(msg, `host: "`, `"`)

	fields["message"] = msg

	e := timeline.NewEvent(ts, timeline.SourceNginxError, "", fields)
	e.Source = timeline.SourceNginxError
	return e
}

func extractField(msg, prefix, delim string) string {
	idx := strings.Index(msg, prefix)
	if idx < 0 {
		return ""
	}
	start := idx + len(prefix)
	end := strings.Index(msg[start:], delim)
	if end < 0 {
		return strings.TrimSpace(msg[start:])
	}
	return strings.TrimSpace(msg[start : start+end])
}

func extractFieldAfter(msg, prefix string) string {
	idx := strings.Index(msg, prefix)
	if idx < 0 {
		return ""
	}
	start := idx + len(prefix)
	for start < len(msg) && msg[start] == ' ' {
		start++
	}
	end := strings.Index(msg[start:], ",")
	if end < 0 {
		return strings.TrimSpace(msg[start:])
	}
	return strings.TrimSpace(msg[start : start+end])
}

func extractQuotedField(msg, prefix, suffix string) string {
	idx := strings.Index(msg, prefix)
	if idx < 0 {
		return ""
	}
	start := idx + len(prefix)
	end := strings.Index(msg[start:], suffix)
	if end < 0 {
		return msg[start:]
	}
	return msg[start : start+end]
}
