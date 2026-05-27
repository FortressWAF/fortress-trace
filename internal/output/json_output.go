// File: internal/output/json_output.go
package output

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/fortress-trace/fortress-trace/internal/timeline"
)

type JSONFormatter struct{}

type jsonEvent struct {
	Timestamp string            `json:"timestamp"`
	Severity  string            `json:"severity"`
	Source    string            `json:"source"`
	RuleIDs   []string          `json:"rule_ids"`
	Tags      []string          `json:"tags"`
	Fields    map[string]string `json:"fields"`
	RawLine   string            `json:"raw_line"`
}

func (f *JSONFormatter) Format(w io.Writer, events []*timeline.Event, _ timeline.TimelineStats) error {
	if _, err := fmt.Fprintf(w, "["); err != nil {
		return err
	}

	for i, e := range events {
		je := jsonEvent{
			Timestamp: e.Timestamp.Format("2006-01-02T15:04:05.000Z07:00"),
			Severity:  e.Severity.String(),
			Source:    e.Source.String(),
			RuleIDs:   e.MatchedRules,
			Tags:      e.Tags,
			Fields:    e.Fields,
			RawLine:   sanitizeRawLine(e.RawLine),
		}
		data, err := json.Marshal(je)
		if err != nil {
			return err
		}
		prefix := "\n"
		if i == 0 {
			prefix = ""
		}
		if _, err := fmt.Fprintf(w, "%s  %s", prefix, string(data)); err != nil {
			return err
		}
	}

	if _, err := fmt.Fprintf(w, "\n]\n"); err != nil {
		return err
	}
	return nil
}

func sanitizeRawLine(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "\"", "\\\"")
	s = strings.ReplaceAll(s, "\n", "\\n")
	s = strings.ReplaceAll(s, "\r", "\\r")
	s = strings.ReplaceAll(s, "\t", "\\t")
	return s
}
