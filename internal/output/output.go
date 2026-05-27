// File: internal/output/output.go
package output

import (
	"io"

	"github.com/fortress-trace/fortress-trace/internal/timeline"
)

type Formatter interface {
	Format(w io.Writer, events []*timeline.Event, stats timeline.TimelineStats) error
}
