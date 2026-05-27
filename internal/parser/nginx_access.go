// File: internal/parser/nginx_access.go
package parser

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/fortress-trace/fortress-trace/internal/timeline"
)

var reAccessLog = regexp.MustCompile(`^(\S+)\s+-\s+(\S+)\s+\[([^\]]+)\]\s+"([^"]*)"\s+(\d+)\s+(\d+)(?:\s+"([^"]*)"\s+"([^"]*)")?`)

var validMethods = map[string]bool{
	"GET": true, "POST": true, "PUT": true, "PATCH": true,
	"DELETE": true, "HEAD": true, "OPTIONS": true, "CONNECT": true, "TRACE": true,
}

type nginxAccessParser struct{}

func init() {
	Register(&nginxAccessParser{})
}

func (p *nginxAccessParser) Name() string { return "nginx_access" }

func (p *nginxAccessParser) CanParse(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	return strings.Contains(base, "access.log") || strings.Contains(base, "access_log")
}

func (p *nginxAccessParser) Parse(ctx context.Context, path string, out chan<- *timeline.Event, errs chan<- error) {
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
		e := parseAccessLine(line)
		if e != nil {
			e.RawLine = line
			out <- e
		}
		return nil
	})
	if err != nil && err != context.Canceled {
		errs <- fmt.Errorf("nginx_access parse %s: %w", path, err)
	}
}

func parseAccessLine(line string) *timeline.Event {
	m := reAccessLog.FindStringSubmatch(line)
	if m == nil {
		return nil
	}

	fields := make(map[string]string, 12)

	remoteAddr := m[1]
	if ip := net.ParseIP(remoteAddr); ip != nil {
		fields["remote_addr"] = remoteAddr
	} else {
		fields["remote_addr_invalid"] = "true"
		fields["remote_addr_raw"] = remoteAddr
	}

	fields["remote_user"] = m[2]
	if m[2] == "-" {
		fields["remote_user"] = ""
	}

	tsRaw := m[3]
	fields["timestamp_raw"] = tsRaw
	ts, err := time.Parse("02/Jan/2006:15:04:05 -0700", tsRaw)
	if err != nil {
		ts = time.Now().UTC()
	}

	request := m[4]
	parts := strings.Fields(request)
	if len(parts) >= 1 {
		method := parts[0]
		if validMethods[method] {
			fields["method"] = method
		} else {
			fields["method_anomalous"] = "true"
			fields["method"] = method
		}
	}
	if len(parts) >= 2 {
		uri := parts[1]
		if idx := strings.Index(uri, "?"); idx >= 0 {
			fields["uri"] = uri[:idx]
			fields["query_string"] = uri[idx+1:]
		} else {
			fields["uri"] = uri
		}
	}
	if len(parts) >= 3 {
		protocol := parts[2]
		switch protocol {
		case "HTTP/1.0", "HTTP/1.1", "HTTP/2.0", "HTTP/3.0":
			fields["protocol"] = protocol
		default:
			fields["protocol_anomalous"] = "true"
			fields["protocol"] = protocol
		}
	}

	statusCode, _ := strconv.Atoi(m[5])
	if statusCode >= 100 && statusCode <= 599 {
		fields["status_code"] = m[5]
	} else {
		fields["status_code_anomalous"] = m[5]
	}

	fields["body_bytes"] = m[6]

	referer := m[7]
	if referer == "-" {
		referer = ""
	}
	fields["referer"] = referer

	ua := m[8]
	if len(ua) > 512 {
		ua = ua[:512]
	}
	fields["user_agent"] = ua

	e := timeline.NewEvent(ts, timeline.SourceNginxAccess, "", fields)
	e.Source = timeline.SourceNginxAccess
	return e
}
