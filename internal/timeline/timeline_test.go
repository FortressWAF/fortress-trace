// File: internal/timeline/timeline_test.go
package timeline

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func makeEvent(ts time.Time, sev Severity, src Source) *Event {
	return &Event{
		Timestamp:    ts,
		Source:       src,
		RawLine:      "test",
		Fields:       map[string]string{},
		MatchedRules: []string{},
		Severity:     sev,
		Tags:         []string{},
	}
}

func TestAdd(t *testing.T) {
	tl := &Timeline{}
	e := makeEvent(time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC), SeverityInfo, SourceSyslog)
	tl.Add(e)
	assert.Equal(t, 1, tl.Len())
}

func TestConcurrentAdd(t *testing.T) {
	tl := &Timeline{}
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ts := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
			tl.Add(makeEvent(ts, SeverityInfo, SourceSyslog))
		}()
	}
	wg.Wait()
	assert.Equal(t, 10, tl.Len())
}

func TestSort(t *testing.T) {
	tl := &Timeline{}
	t1 := time.Date(2024, 1, 1, 0, 0, 3, 0, time.UTC)
	t2 := time.Date(2024, 1, 1, 0, 0, 1, 0, time.UTC)
	t3 := time.Date(2024, 1, 1, 0, 0, 2, 0, time.UTC)

	tl.Add(makeEvent(t1, SeverityInfo, SourceSyslog))
	tl.Add(makeEvent(t2, SeverityInfo, SourceSyslog))
	tl.Add(makeEvent(t3, SeverityInfo, SourceSyslog))

	tl.Sort()
	events := tl.Events()
	assert.True(t, events[0].Timestamp.Before(events[1].Timestamp))
	assert.True(t, events[1].Timestamp.Before(events[2].Timestamp))
}

func TestFilterBoundary(t *testing.T) {
	tl := &Timeline{}
	ts := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)

	tl.Add(makeEvent(ts, SeverityInfo, SourceSyslog))
	tl.Add(makeEvent(ts, SeverityLow, SourceAuth))
	tl.Add(makeEvent(ts, SeverityHigh, SourceNginxAccess))
	tl.Add(makeEvent(ts, SeverityCritical, SourceNginxError))

	filtered := tl.Filter(SeverityHigh)
	require.Equal(t, 2, len(filtered))
	assert.Equal(t, SeverityHigh, filtered[0].Severity)
	assert.Equal(t, SeverityCritical, filtered[1].Severity)
}

func TestFilterNone(t *testing.T) {
	tl := &Timeline{}
	ts := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	tl.Add(makeEvent(ts, SeverityInfo, SourceSyslog))
	filtered := tl.Filter(SeverityCritical)
	assert.Equal(t, 0, len(filtered))
}

func TestStats(t *testing.T) {
	tl := &Timeline{}
	ts := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)

	e1 := makeEvent(ts, SeverityInfo, SourceSyslog)
	e1.MatchedRules = []string{"RULE-001"}
	tl.Add(e1)

	e2 := makeEvent(ts, SeverityHigh, SourceAuth)
	e2.MatchedRules = []string{"RULE-001", "RULE-002"}
	tl.Add(e2)

	stats := tl.Stats()
	assert.Equal(t, 2, stats.Total)
	assert.Equal(t, 1, stats.BySeverity[SeverityInfo])
	assert.Equal(t, 1, stats.BySeverity[SeverityHigh])
	assert.Equal(t, 1, stats.BySource[SourceSyslog])
	assert.Equal(t, 1, stats.BySource[SourceAuth])
	assert.Equal(t, []string{"RULE-001", "RULE-002"}, stats.MatchedRuleIDs)
}

func TestLen(t *testing.T) {
	tl := &Timeline{}
	assert.Equal(t, 0, tl.Len())
	tl.Add(makeEvent(time.Now(), SeverityInfo, SourceSyslog))
	assert.Equal(t, 1, tl.Len())
}
