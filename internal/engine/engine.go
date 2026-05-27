// File: internal/engine/engine.go
package engine

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fortress-trace/fortress-trace/internal/timeline"
)

type Engine struct {
	rules            []*Rule
	compiledRegexps  map[string]*regexp.Regexp
	aggregationState map[string]map[string][]time.Time
	mu               sync.RWMutex
}

func NewEngine(rules []*Rule) (*Engine, error) {
	reMap, err := CompileRegexes(rules, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("compiling regexes: %w", err)
	}

	for _, r := range rules {
		if r.Aggregation != nil {
			if r.Aggregation.Threshold < 2 {
				return nil, fmt.Errorf("%w: %s aggregation threshold < 2", ErrRuleInvalid, r.ID)
			}
			if _, err := time.ParseDuration(r.Aggregation.Window); err != nil {
				return nil, fmt.Errorf("%w: %s invalid window %q", ErrRuleInvalid, r.ID, r.Aggregation.Window)
			}
		}
	}

	return &Engine{
		rules:            rules,
		compiledRegexps:  reMap,
		aggregationState: make(map[string]map[string][]time.Time),
	}, nil
}

// Evaluate returns all rules that match the given event.
func (e *Engine) Evaluate(event *timeline.Event) []*Rule {
	var matched []*Rule

	for _, r := range e.rules {
		if len(r.Sources) > 0 {
			srcName := event.Source.String()
			if !contains(r.Sources, srcName) {
				continue
			}
		}

		if r.Aggregation != nil {
			if evaluateConditions(r, event, e.compiledRegexps) {
				if e.evaluateAggregation(r, event) {
					matched = append(matched, r)
				}
			}
			continue
		}

		if evaluateConditions(r, event, e.compiledRegexps) {
			matched = append(matched, r)
		}
	}

	return matched
}

func evaluateConditions(r *Rule, event *timeline.Event, compiled map[string]*regexp.Regexp) bool {
	if len(r.Conditions) == 0 {
		return false
	}

	if r.Logic == LogicOR {
		for i, c := range r.Conditions {
			if evalCondition(c, event, compiled[fmt.Sprintf("%s:%d", r.ID, i)]) {
				return true
			}
		}
		return false
	}

	for i, c := range r.Conditions {
		if !evalCondition(c, event, compiled[fmt.Sprintf("%s:%d", r.ID, i)]) {
			return false
		}
	}
	return true
}

func evalCondition(c RuleCondition, event *timeline.Event, re *regexp.Regexp) bool {
	val, ok := event.Fields[c.Field]

	switch c.Operator {
	case OpExists:
		return ok && val != ""
	case OpNotExists:
		return !ok || val == ""
	case OpEquals:
		return ok && val == c.Value
	case OpNotEquals:
		return !ok || val != c.Value
	case OpContains:
		return ok && strings.Contains(strings.ToLower(val), strings.ToLower(c.Value))
	case OpNotContains:
		return !ok || !strings.Contains(strings.ToLower(val), strings.ToLower(c.Value))
	case OpMatchesRegex:
		if !ok || re == nil {
			return false
		}
		return re.MatchString(val)
	case OpGreaterThan:
		if !ok {
			return false
		}
		v, err := strconv.ParseFloat(val, 64)
		if err != nil {
			return false
		}
		target, err := strconv.ParseFloat(c.Value, 64)
		if err != nil {
			return false
		}
		return v > target
	case OpLessThan:
		if !ok {
			return false
		}
		v, err := strconv.ParseFloat(val, 64)
		if err != nil {
			return false
		}
		target, err := strconv.ParseFloat(c.Value, 64)
		if err != nil {
			return false
		}
		return v < target
	}
	return false
}

func (e *Engine) evaluateAggregation(r *Rule, event *timeline.Event) bool {
	e.mu.Lock()
	defer e.mu.Unlock()

	groupBy := r.Aggregation.GroupBy
	key := event.Fields[groupBy]
	if key == "" {
		return false
	}

	if e.aggregationState[r.ID] == nil {
		e.aggregationState[r.ID] = make(map[string][]time.Time)
	}

	// Append event timestamp to the sliding window buffer for this key
	e.aggregationState[r.ID][key] = append(e.aggregationState[r.ID][key], event.Timestamp)
	ts := e.aggregationState[r.ID][key]

	// Evict timestamps older than the window duration using binary search
	cutoff := event.Timestamp.Add(-r.Aggregation.Duration)
	pos := sort.Search(len(ts), func(i int) bool {
		return ts[i].After(cutoff)
	})
	if pos > 0 {
		e.aggregationState[r.ID][key] = ts[pos:]
	}
	count := len(e.aggregationState[r.ID][key])

	return count >= r.Aggregation.Threshold
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
