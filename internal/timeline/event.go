// File: internal/timeline/event.go
package timeline

import (
	"strings"
	"time"
	"unicode"
)

type Severity int

const (
	SeverityInfo     Severity = iota
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

var severityNames = map[Severity]string{
	SeverityInfo:     "info",
	SeverityLow:      "low",
	SeverityMedium:   "medium",
	SeverityHigh:     "high",
	SeverityCritical: "critical",
}

var severityFromName = map[string]Severity{
	"info":     SeverityInfo,
	"low":      SeverityLow,
	"medium":   SeverityMedium,
	"high":     SeverityHigh,
	"critical": SeverityCritical,
}

func (s Severity) String() string {
	if n, ok := severityNames[s]; ok {
		return n
	}
	return "unknown"
}

func SeverityFromString(s string) (Severity, bool) {
	v, ok := severityFromName[strings.ToLower(s)]
	return v, ok
}

type Source int

const (
	SourceSyslog Source = iota
	SourceAuth
	SourceNginxAccess
	SourceNginxError
	SourceEVTX
	SourceUnknown
)

var sourceNames = map[Source]string{
	SourceSyslog:       "syslog",
	SourceAuth:         "auth",
	SourceNginxAccess:  "nginx_access",
	SourceNginxError:   "nginx_error",
	SourceEVTX:         "evtx",
	SourceUnknown:      "unknown",
}

func (s Source) String() string {
	if n, ok := sourceNames[s]; ok {
		return n
	}
	return "unknown"
}

func SourceFromString(s string) (Source, bool) {
	switch strings.ToLower(s) {
	case "syslog":
		return SourceSyslog, true
	case "auth":
		return SourceAuth, true
	case "nginx_access":
		return SourceNginxAccess, true
	case "nginx_error":
		return SourceNginxError, true
	case "evtx":
		return SourceEVTX, true
	default:
		return SourceUnknown, false
	}
}

const (
	MaxRawLineBytes  = 4096
	MaxFieldValueLen = 512
	truncSuffix      = "[TRUNCATED]"
)

type Event struct {
	Timestamp    time.Time
	Source       Source
	RawLine      string
	Fields       map[string]string
	MatchedRules []string
	Severity     Severity
	Tags         []string
}

func NewEvent(ts time.Time, src Source, raw string, fields map[string]string) *Event {
	if ts.IsZero() {
		ts = time.Date(1970, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	if len(raw) > MaxRawLineBytes {
		raw = raw[:MaxRawLineBytes] + truncSuffix
	}
	for k, v := range fields {
		fields[k] = sanitizeFieldValue(v)
	}
	return &Event{
		Timestamp:    ts.UTC(),
		Source:       src,
		RawLine:      raw,
		Fields:       fields,
		MatchedRules: make([]string, 0),
		Tags:         make([]string, 0),
		Severity:     SeverityInfo,
	}
}

func sanitizeFieldValue(v string) string {
	if len(v) > MaxFieldValueLen {
		v = v[:MaxFieldValueLen]
	}
	var b strings.Builder
	b.Grow(len(v))
	for _, r := range v {
		if r == 0 || unicode.IsControl(r) && r != '\t' && r != '\n' {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
