// File: internal/engine/engine_test.go
package engine

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/fortress-trace/fortress-trace/internal/timeline"
)

func makeEvent(fields map[string]string) *timeline.Event {
	return &timeline.Event{
		Timestamp:    time.Now(),
		Fields:       fields,
		MatchedRules: []string{},
		Tags:         []string{},
	}
}

func TestOperatorEquals(t *testing.T) {
	r := &Rule{
		ID:       "TEST-001",
		Name:     "test",
		Severity: "medium",
		Logic:    LogicAND,
		Conditions: []RuleCondition{
			{Field: "status", Operator: OpEquals, Value: "ok"},
		},
	}
	eng, err := NewEngine([]*Rule{r})
	require.NoError(t, err)

	matched := eng.Evaluate(makeEvent(map[string]string{"status": "ok"}))
	assert.Equal(t, 1, len(matched))

	matched = eng.Evaluate(makeEvent(map[string]string{"status": "fail"}))
	assert.Equal(t, 0, len(matched))

	matched = eng.Evaluate(makeEvent(map[string]string{}))
	assert.Equal(t, 0, len(matched))
}

func TestOperatorNotEquals(t *testing.T) {
	r := &Rule{
		ID:       "TEST-002",
		Name:     "test",
		Severity: "medium",
		Logic:    LogicAND,
		Conditions: []RuleCondition{
			{Field: "status", Operator: OpNotEquals, Value: "fail"},
		},
	}
	eng, err := NewEngine([]*Rule{r})
	require.NoError(t, err)

	assert.Equal(t, 1, len(eng.Evaluate(makeEvent(map[string]string{"status": "ok"}))))
	assert.Equal(t, 0, len(eng.Evaluate(makeEvent(map[string]string{"status": "fail"}))))
}

func TestOperatorContains(t *testing.T) {
	r := &Rule{
		ID:       "TEST-003",
		Name:     "test",
		Severity: "medium",
		Logic:    LogicAND,
		Conditions: []RuleCondition{
			{Field: "message", Operator: OpContains, Value: "ERROR"},
		},
	}
	eng, err := NewEngine([]*Rule{r})
	require.NoError(t, err)

	assert.Equal(t, 1, len(eng.Evaluate(makeEvent(map[string]string{"message": "something ERROR happened"}))))
	assert.Equal(t, 0, len(eng.Evaluate(makeEvent(map[string]string{"message": "everything is fine"}))))
}

func TestOperatorNotContains(t *testing.T) {
	r := &Rule{
		ID:       "TEST-004",
		Name:     "test",
		Severity: "medium",
		Logic:    LogicAND,
		Conditions: []RuleCondition{
			{Field: "message", Operator: OpNotContains, Value: "ERROR"},
		},
	}
	eng, err := NewEngine([]*Rule{r})
	require.NoError(t, err)

	assert.Equal(t, 1, len(eng.Evaluate(makeEvent(map[string]string{"message": "everything is fine"}))))
	assert.Equal(t, 0, len(eng.Evaluate(makeEvent(map[string]string{"message": "something ERROR happened"}))))
}

func TestOperatorMatchesRegex(t *testing.T) {
	r := &Rule{
		ID:       "TEST-005",
		Name:     "test",
		Severity: "medium",
		Logic:    LogicAND,
		Conditions: []RuleCondition{
			{Field: "uri", Operator: OpMatchesRegex, Value: `(?i)union\s+select`},
		},
	}
	eng, err := NewEngine([]*Rule{r})
	require.NoError(t, err)

	assert.Equal(t, 1, len(eng.Evaluate(makeEvent(map[string]string{"uri": "/page?id=1 UNION SELECT * FROM users"}))))
	assert.Equal(t, 0, len(eng.Evaluate(makeEvent(map[string]string{"uri": "/page?id=1"}))))
}

func TestOperatorGreaterThan(t *testing.T) {
	r := &Rule{
		ID:       "TEST-006",
		Name:     "test",
		Severity: "medium",
		Logic:    LogicAND,
		Conditions: []RuleCondition{
			{Field: "count", Operator: OpGreaterThan, Value: "100"},
		},
	}
	eng, err := NewEngine([]*Rule{r})
	require.NoError(t, err)

	assert.Equal(t, 1, len(eng.Evaluate(makeEvent(map[string]string{"count": "150"}))))
	assert.Equal(t, 0, len(eng.Evaluate(makeEvent(map[string]string{"count": "50"}))))
	assert.Equal(t, 0, len(eng.Evaluate(makeEvent(map[string]string{"count": "abc"}))))
}

func TestOperatorLessThan(t *testing.T) {
	r := &Rule{
		ID:       "TEST-007",
		Name:     "test",
		Severity: "medium",
		Logic:    LogicAND,
		Conditions: []RuleCondition{
			{Field: "count", Operator: OpLessThan, Value: "10"},
		},
	}
	eng, err := NewEngine([]*Rule{r})
	require.NoError(t, err)

	assert.Equal(t, 1, len(eng.Evaluate(makeEvent(map[string]string{"count": "5"}))))
	assert.Equal(t, 0, len(eng.Evaluate(makeEvent(map[string]string{"count": "15"}))))
}

func TestOperatorExists(t *testing.T) {
	r := &Rule{
		ID:       "TEST-008",
		Name:     "test",
		Severity: "medium",
		Logic:    LogicAND,
		Conditions: []RuleCondition{
			{Field: "username", Operator: OpExists, Value: ""},
		},
	}
	eng, err := NewEngine([]*Rule{r})
	require.NoError(t, err)

	assert.Equal(t, 1, len(eng.Evaluate(makeEvent(map[string]string{"username": "alice"}))))
	assert.Equal(t, 0, len(eng.Evaluate(makeEvent(map[string]string{}))))
	assert.Equal(t, 0, len(eng.Evaluate(makeEvent(map[string]string{"username": ""}))))
}

func TestOperatorNotExists(t *testing.T) {
	r := &Rule{
		ID:       "TEST-009",
		Name:     "test",
		Severity: "medium",
		Logic:    LogicAND,
		Conditions: []RuleCondition{
			{Field: "username", Operator: OpNotExists, Value: ""},
		},
	}
	eng, err := NewEngine([]*Rule{r})
	require.NoError(t, err)

	assert.Equal(t, 1, len(eng.Evaluate(makeEvent(map[string]string{}))))
	assert.Equal(t, 1, len(eng.Evaluate(makeEvent(map[string]string{"username": ""}))))
	assert.Equal(t, 0, len(eng.Evaluate(makeEvent(map[string]string{"username": "alice"}))))
}

func TestANDLogic(t *testing.T) {
	r := &Rule{
		ID:       "TEST-010",
		Name:     "test",
		Severity: "medium",
		Logic:    LogicAND,
		Conditions: []RuleCondition{
			{Field: "ssh_event", Operator: OpEquals, Value: "accepted"},
			{Field: "auth_method", Operator: OpEquals, Value: "publickey"},
		},
	}
	eng, err := NewEngine([]*Rule{r})
	require.NoError(t, err)

	assert.Equal(t, 1, len(eng.Evaluate(makeEvent(map[string]string{"ssh_event": "accepted", "auth_method": "publickey"}))))
	assert.Equal(t, 0, len(eng.Evaluate(makeEvent(map[string]string{"ssh_event": "accepted", "auth_method": "password"}))))
	assert.Equal(t, 0, len(eng.Evaluate(makeEvent(map[string]string{"ssh_event": "failed", "auth_method": "publickey"}))))
}

func TestORLogic(t *testing.T) {
	r := &Rule{
		ID:       "TEST-011",
		Name:     "test",
		Severity: "medium",
		Logic:    LogicOR,
		Conditions: []RuleCondition{
			{Field: "method", Operator: OpEquals, Value: "PROPFIND"},
			{Field: "method", Operator: OpEquals, Value: "CONNECT"},
		},
	}
	eng, err := NewEngine([]*Rule{r})
	require.NoError(t, err)

	assert.Equal(t, 1, len(eng.Evaluate(makeEvent(map[string]string{"method": "PROPFIND"}))))
	assert.Equal(t, 1, len(eng.Evaluate(makeEvent(map[string]string{"method": "CONNECT"}))))
	assert.Equal(t, 0, len(eng.Evaluate(makeEvent(map[string]string{"method": "GET"}))))
}

func TestSourceFiltering(t *testing.T) {
	r := &Rule{
		ID:       "TEST-012",
		Name:     "test",
		Severity: "medium",
		Sources:  []string{"auth"},
		Logic:    LogicAND,
		Conditions: []RuleCondition{
			{Field: "ssh_event", Operator: OpEquals, Value: "failed"},
		},
	}
	eng, err := NewEngine([]*Rule{r})
	require.NoError(t, err)

	evt := makeEvent(map[string]string{"ssh_event": "failed"})
	evt.Source = timeline.SourceAuth
	assert.Equal(t, 1, len(eng.Evaluate(evt)))

	evt.Source = timeline.SourceSyslog
	assert.Equal(t, 0, len(eng.Evaluate(evt)))
}

func TestInvalidRegex(t *testing.T) {
	r := &Rule{
		ID:       "TEST-INVALID-REGEX",
		Name:     "test",
		Severity: "medium",
		Logic:    LogicAND,
		Conditions: []RuleCondition{
			{Field: "uri", Operator: OpMatchesRegex, Value: `[invalid-regex`},
		},
	}
	_, err := NewEngine([]*Rule{r})
	require.Error(t, err)
}

func TestConcurrentEvaluate(t *testing.T) {
	r := &Rule{
		ID:       "TEST-CONC",
		Name:     "test",
		Severity: "medium",
		Logic:    LogicAND,
		Conditions: []RuleCondition{
			{Field: "status", Operator: OpEquals, Value: "ok"},
		},
	}
	eng, err := NewEngine([]*Rule{r})
	require.NoError(t, err)

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			matched := eng.Evaluate(makeEvent(map[string]string{"status": "ok"}))
			assert.Equal(t, 1, len(matched))
		}()
	}
	wg.Wait()
}

func TestAggregationWindow(t *testing.T) {
	r := &Rule{
		ID:       "TEST-AGG-001",
		Name:     "test aggregation",
		Severity: "high",
		Logic:    LogicAND,
		Conditions: []RuleCondition{
			{Field: "ssh_event", Operator: OpEquals, Value: "failed"},
		},
		Aggregation: &AggregationConfig{
			GroupBy:   "source_ip",
			Threshold: 3,
			Window:    "2m",
			Duration:  2 * time.Minute,
		},
	}
	eng, err := NewEngine([]*Rule{r})
	require.NoError(t, err)

	now := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	ip := "10.0.0.1"

	// First two events should not trigger
	for i := 0; i < 2; i++ {
		e := makeEvent(map[string]string{"ssh_event": "failed", "source_ip": ip})
		e.Timestamp = now.Add(time.Duration(i) * time.Second)
		matched := eng.Evaluate(e)
		assert.Equal(t, 0, len(matched), "event %d should not trigger", i)
	}

	// Third event within window should trigger
	e := makeEvent(map[string]string{"ssh_event": "failed", "source_ip": ip})
	e.Timestamp = now.Add(5 * time.Second)
	matched := eng.Evaluate(e)
	assert.Equal(t, 1, len(matched))
	assert.Equal(t, "TEST-AGG-001", matched[0].ID)

	// Fourth event should also trigger (already past threshold)
	e4 := makeEvent(map[string]string{"ssh_event": "failed", "source_ip": ip})
	e4.Timestamp = now.Add(10 * time.Second)
	matched = eng.Evaluate(e4)
	assert.Equal(t, 1, len(matched))
}

func TestAggregationWindowEviction(t *testing.T) {
	r := &Rule{
		ID:       "TEST-AGG-002",
		Name:     "test eviction",
		Severity: "high",
		Logic:    LogicAND,
		Conditions: []RuleCondition{
			{Field: "event", Operator: OpEquals, Value: "login"},
		},
		Aggregation: &AggregationConfig{
			GroupBy:   "user",
			Threshold: 3,
			Window:    "5m",
			Duration:  5 * time.Minute,
		},
	}
	eng, err := NewEngine([]*Rule{r})
	require.NoError(t, err)

	base := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)

	// Add 2 events within window
	for i := 0; i < 2; i++ {
		e := makeEvent(map[string]string{"event": "login", "user": "alice"})
		e.Timestamp = base.Add(time.Duration(i) * time.Minute)
		eng.Evaluate(e)
	}

	// Add event outside window (10 min later)
	e3 := makeEvent(map[string]string{"event": "login", "user": "alice"})
	e3.Timestamp = base.Add(10 * time.Minute)
	matched := eng.Evaluate(e3)
	assert.Equal(t, 0, len(matched), "old events should be evicted")
}
