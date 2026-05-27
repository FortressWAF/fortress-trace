// File: internal/output/csv_output.go
package output

import (
	"encoding/csv"

	"io"
	"strings"

	"github.com/fortress-trace/fortress-trace/internal/timeline"
)

type CSVFormatter struct{}

func (f *CSVFormatter) Format(w io.Writer, events []*timeline.Event, _ timeline.TimelineStats) error {
	cw := csv.NewWriter(w)

	header := []string{"timestamp", "severity", "source", "rule_ids", "tags", "remote_ip", "username", "uri", "status_code", "raw_line"}
	if err := cw.Write(header); err != nil {
		return err
	}

	for i, e := range events {
		ruleIDs := strings.Join(e.MatchedRules, "|")
		tags := strings.Join(e.Tags, "|")

		row := []string{
			e.Timestamp.Format("2006-01-02T15:04:05Z"),
			e.Severity.String(),
			e.Source.String(),
			ruleIDs,
			tags,
			e.Fields["remote_addr"],
			e.Fields["username"],
			e.Fields["uri"],
			e.Fields["status_code"],
			sanitizeCSVField(e.RawLine),
		}
		if err := cw.Write(row); err != nil {
			return err
		}

		if i > 0 && i%100 == 0 {
			cw.Flush()
			if err := cw.Error(); err != nil {
				return err
			}
		}
	}

	cw.Flush()
	return cw.Error()
}

func sanitizeCSVField(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	return s
}
