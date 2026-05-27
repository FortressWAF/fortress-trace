// File: internal/timeline/timeline.go
package timeline

import (
	"sort"
	"sync"
	"time"
)

type TimelineStats struct {
	Total          int
	BySeverity     map[Severity]int
	BySource       map[Source]int
	TimeRange      [2]time.Time
	MatchedRuleIDs []string
}

type Timeline struct {
	mu     sync.Mutex
	events []*Event
}

func (t *Timeline) Add(e *Event) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.events = append(t.events, e)
}

func (t *Timeline) Sort() {
	t.mu.Lock()
	defer t.mu.Unlock()
	sort.SliceStable(t.events, func(i, j int) bool {
		return t.events[i].Timestamp.Before(t.events[j].Timestamp)
	})
}

func (t *Timeline) Filter(minSeverity Severity) []*Event {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.events) == 0 {
		return nil
	}
	out := make([]*Event, 0, len(t.events)/2)
	for _, e := range t.events {
		if e.Severity >= minSeverity {
			out = append(out, e)
		}
	}
	return out
}

func (t *Timeline) Len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.events)
}

func (t *Timeline) Events() []*Event {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]*Event, len(t.events))
	copy(out, t.events)
	return out
}

func (t *Timeline) Stats() TimelineStats {
	t.mu.Lock()
	defer t.mu.Unlock()

	stats := TimelineStats{
		BySeverity: make(map[Severity]int),
		BySource:   make(map[Source]int),
	}
	ruleSet := make(map[string]struct{})

	for i, e := range t.events {
		stats.BySeverity[e.Severity]++
		stats.BySource[e.Source]++
		for _, id := range e.MatchedRules {
			ruleSet[id] = struct{}{}
		}
		if i == 0 {
			stats.TimeRange[0] = e.Timestamp
		}
		if i == len(t.events)-1 || e.Timestamp.After(stats.TimeRange[1]) {
			stats.TimeRange[1] = e.Timestamp
		}
	}

	stats.Total = len(t.events)
	stats.MatchedRuleIDs = make([]string, 0, len(ruleSet))
	for id := range ruleSet {
		stats.MatchedRuleIDs = append(stats.MatchedRuleIDs, id)
	}
	sort.Strings(stats.MatchedRuleIDs)
	return stats
}
