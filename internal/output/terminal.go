// File: internal/output/terminal.go
package output

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/fatih/color"
	"github.com/fortress-trace/fortress-trace/internal/timeline"
)

type TerminalFormatter struct {
	colorEnabled bool
}

func NewTerminalFormatter() *TerminalFormatter {
	enabled := true
	if os.Getenv("NO_COLOR") != "" {
		enabled = false
	}
	if fi, _ := os.Stdout.Stat(); (fi.Mode() & os.ModeCharDevice) == 0 {
		enabled = false
	}
	return &TerminalFormatter{colorEnabled: enabled}
}

func (f *TerminalFormatter) severityColor(s timeline.Severity) *color.Color {
	if !f.colorEnabled {
		return color.New()
	}
	switch s {
	case timeline.SeverityCritical:
		return color.New(color.FgRed, color.Bold)
	case timeline.SeverityHigh:
		return color.New(color.FgRed)
	case timeline.SeverityMedium:
		return color.New(color.FgYellow)
	case timeline.SeverityLow:
		return color.New(color.FgCyan)
	default:
		return color.New(color.FgWhite)
	}
}

func (f *TerminalFormatter) Format(w io.Writer, events []*timeline.Event, stats timeline.TimelineStats) error {
	for _, e := range events {
		c := f.severityColor(e.Severity)
		sevStr := strings.ToUpper(e.Severity.String())

		ruleIDs := strings.Join(e.MatchedRules, ", ")
		if ruleIDs == "" {
			ruleIDs = "-"
		}

		ts := e.Timestamp.Format("2006-01-02 15:04:05 UTC")
		_, _ = fmt.Fprintf(w, "[%s] [%s] %s: %s\n", ts, c.Sprint(sevStr), ruleIDs, "matched event")
		_, _ = fmt.Fprintf(w, "  Source:  %s\n", e.Source.String())
		for k, v := range e.Fields {
			if len(v) > 80 {
				v = v[:80] + "..."
			}
			_, _ = fmt.Fprintf(w, "  %s:  %s\n", k, v)
		}
		if len(e.Tags) > 0 {
			_, _ = fmt.Fprintf(w, "  Tags:    %s\n", strings.Join(e.Tags, ", "))
		} else {
			_, _ = fmt.Fprintf(w, "  Tags:    -\n")
		}
		raw := e.RawLine
		if len(raw) > 200 {
			raw = raw[:200] + "..."
		}
		_, _ = fmt.Fprintf(w, "  Raw:     %s\n", raw)
		_, _ = fmt.Fprintf(w, "\n")
	}

	f.printSummary(w, stats)
	return nil
}

func (f *TerminalFormatter) printSummary(w io.Writer, stats timeline.TimelineStats) {
	div := strings.Repeat("─", 55)
	_, _ = fmt.Fprintf(w, "%s\n", div)
	_, _ = fmt.Fprintf(w, "SCAN SUMMARY\n")
	_, _ = fmt.Fprintf(w, "  Events parsed:    %d\n", stats.Total)
	matched := stats.BySeverity[timeline.SeverityInfo] +
		stats.BySeverity[timeline.SeverityLow] +
		stats.BySeverity[timeline.SeverityMedium] +
		stats.BySeverity[timeline.SeverityHigh] +
		stats.BySeverity[timeline.SeverityCritical]
	_, _ = fmt.Fprintf(w, "  Events matched:   %d\n", matched)
	_, _ = fmt.Fprintf(w, "  Critical:         %d\n", stats.BySeverity[timeline.SeverityCritical])
	_, _ = fmt.Fprintf(w, "  High:             %d\n", stats.BySeverity[timeline.SeverityHigh])
	_, _ = fmt.Fprintf(w, "  Medium:           %d\n", stats.BySeverity[timeline.SeverityMedium])
	_, _ = fmt.Fprintf(w, "  Low:              %d\n", stats.BySeverity[timeline.SeverityLow])
	_, _ = fmt.Fprintf(w, "  Info:             %d\n", stats.BySeverity[timeline.SeverityInfo])
	_, _ = fmt.Fprintf(w, "  Time range:       %s → %s UTC\n",
		stats.TimeRange[0].Format("2006-01-02 15:04:05"),
		stats.TimeRange[1].Format("2006-01-02 15:04:05"))
	_, _ = fmt.Fprintf(w, "%s\n", div)
}
