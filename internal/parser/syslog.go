// File: internal/parser/syslog.go
package parser

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/fortress-trace/fortress-trace/internal/timeline"
)

var (
	reRFC5424 = regexp.MustCompile(`^<(\d{1,3})>(\d)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(.*)$`)

	reRFC3164 = regexp.MustCompile(`^<(\d{1,3})>?([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(\S+?)(?:\[(\d+)\])?:\s*(.*)$`)

	reRFC3164NoPri = regexp.MustCompile(`^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(\S+?)(?:\[(\d+)\])?:\s*(.*)$`)
)

var facilityNames = map[int]string{
	0:  "kern",
	1:  "user",
	2:  "mail",
	3:  "daemon",
	4:  "auth",
	5:  "syslog",
	6:  "lpr",
	7:  "news",
	8:  "uucp",
	9:  "cron",
	10: "authpriv",
	11: "ftp",
	16: "local0",
	17: "local1",
	18: "local2",
	19: "local3",
	20: "local4",
	21: "local5",
	22: "local6",
	23: "local7",
}

var severityLabels = map[int]string{
	0: "emerg",
	1: "alert",
	2: "crit",
	3: "err",
	4: "warning",
	5: "notice",
	6: "info",
	7: "debug",
}

type syslogParser struct{}

func init() {
	Register(&syslogParser{})
}

func (p *syslogParser) Name() string { return "syslog" }

func (p *syslogParser) CanParse(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	if strings.Contains(base, "auth") || strings.Contains(base, "secure") {
		return false
	}
	ext := filepath.Ext(path)
	return ext == ".log" || ext == ".syslog" || strings.Contains(base, "syslog")
}

func (p *syslogParser) Parse(ctx context.Context, path string, out chan<- *timeline.Event, errs chan<- error) {
	defer func() {
		if r := recover(); r != nil {
			errs <- fmt.Errorf("parser panic (this is a bug, please report): %v", r)
		}
	}()
	defer close(out)
	defer close(errs)

	var timezone *time.Location
	if tz, err := parseTimezoneConfig(ctx); err == nil {
		timezone = tz
	} else {
		timezone = time.UTC
	}

	err := OpenAndScan(ctx, path, func(line string, _ int) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		e := parseSyslogLine(line, timezone)
		if e != nil {
			e.RawLine = line
			out <- e
		} else {
			e2 := timeline.NewEvent(time.Time{}, timeline.SourceSyslog, line, map[string]string{
				"parse_error": "unrecognized syslog format",
			})
			e2.Source = timeline.SourceSyslog
			out <- e2
		}
		return nil
	})
	if err != nil && err != context.Canceled {
		errs <- fmt.Errorf("syslog parse %s: %w", path, err)
	}
}

func parseSyslogLine(line string, tz *time.Location) *timeline.Event {
	if m := reRFC5424.FindStringSubmatch(line); m != nil {
		return buildRFC5424(m, tz)
	}
	if m := reRFC3164.FindStringSubmatch(line); m != nil {
		return buildRFC3164(m, tz, true)
	}
	if m := reRFC3164NoPri.FindStringSubmatch(line); m != nil {
		return buildRFC3164NoPri(m, tz)
	}
	return nil
}

func buildRFC5424(m []string, tz *time.Location) *timeline.Event {
	pri, _ := strconv.Atoi(m[1])
	facility := pri / 8
	severity := pri % 8

	ts, err := time.ParseInLocation(time.RFC3339Nano, m[3], tz)
	if err != nil {
		ts = time.Now().In(tz)
	}

	fields := map[string]string{
		"facility":       facilityName(facility),
		"severity_label": severityLabel(severity),
		"hostname":       m[4],
		"program":        m[5],
		"pid":            m[6],
		"message":        m[9],
	}
	if m[6] == "-" {
		delete(fields, "pid")
	}
	if m[5] == "-" {
		delete(fields, "program")
	}

	e := timeline.NewEvent(ts, timeline.SourceSyslog, "", fields)
	e.Source = timeline.SourceSyslog
	return e
}

func buildRFC3164(m []string, tz *time.Location, hasPri bool) *timeline.Event {
	var pri int
	var tsStr string
	var hostname, program, pid, msg string

	if hasPri {
		pri, _ = strconv.Atoi(m[1])
		tsStr = m[2]
		hostname = m[3]
		program = m[4]
		pid = m[5]
		msg = m[6]
	} else {
		return nil
	}

	facility := pri / 8
	severity := pri % 8

	ts := parseRFC3164Timestamp(tsStr, tz)

	fields := map[string]string{
		"facility":       facilityName(facility),
		"severity_label": severityLabel(severity),
		"hostname":       hostname,
		"program":        program,
		"message":        msg,
	}
	if pid != "" {
		fields["pid"] = pid
	}

	e := timeline.NewEvent(ts, timeline.SourceSyslog, "", fields)
	e.Source = timeline.SourceSyslog
	return e
}

func buildRFC3164NoPri(m []string, tz *time.Location) *timeline.Event {
	ts := parseRFC3164Timestamp(m[1], tz)
	fields := map[string]string{
		"hostname": m[2],
		"program":  m[3],
		"message":  m[5],
	}
	if m[4] != "" {
		fields["pid"] = m[4]
	}

	e := timeline.NewEvent(ts, timeline.SourceSyslog, "", fields)
	e.Source = timeline.SourceSyslog
	return e
}

func parseRFC3164Timestamp(s string, tz *time.Location) time.Time {
	s = strings.TrimSpace(s)
	layouts := []string{
		"Jan 2 15:04:05",
		"Jan  2 15:04:05",
		"Jan 02 15:04:05",
	}
	for _, layout := range layouts {
		if t, err := time.ParseInLocation(layout, s, tz); err == nil {
			year := time.Now().In(tz).Year()
			return time.Date(year, t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, tz).UTC()
		}
	}
	return time.Now().In(tz)
}

func facilityName(f int) string {
	if n, ok := facilityNames[f]; ok {
		return n
	}
	return fmt.Sprintf("unknown(%d)", f)
}

func severityLabel(s int) string {
	if n, ok := severityLabels[s]; ok {
		return n
	}
	return fmt.Sprintf("unknown(%d)", s)
}

func parseTimezoneConfig(ctx context.Context) (*time.Location, error) {
	if v := ctx.Value("timezone"); v != nil {
		if s, ok := v.(string); ok {
			return time.LoadLocation(s)
		}
	}
	return time.UTC, nil
}
