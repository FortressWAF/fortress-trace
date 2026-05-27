// File: internal/engine/rule.go
package engine

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"

	"time"

	"gopkg.in/yaml.v3"
)

var (
	ErrRuleIDConflict = errors.New("duplicate rule ID")
	ErrRuleInvalid    = errors.New("rule validation failed")
)

type RuleConditionOperator string

const (
	OpEquals       RuleConditionOperator = "equals"
	OpContains     RuleConditionOperator = "contains"
	OpMatchesRegex RuleConditionOperator = "matches_regex"
	OpGreaterThan  RuleConditionOperator = "greater_than"
	OpLessThan     RuleConditionOperator = "less_than"
	OpExists       RuleConditionOperator = "exists"
	OpNotExists    RuleConditionOperator = "not_exists"
	OpNotEquals    RuleConditionOperator = "not_equals"
	OpNotContains  RuleConditionOperator = "not_contains"
)

var validOperators = map[RuleConditionOperator]bool{
	OpEquals: true, OpContains: true, OpMatchesRegex: true,
	OpGreaterThan: true, OpLessThan: true, OpExists: true,
	OpNotExists: true, OpNotEquals: true, OpNotContains: true,
}

type RuleCondition struct {
	Field    string                `yaml:"field"`
	Operator RuleConditionOperator `yaml:"operator"`
	Value    string                `yaml:"value"`
}

type RuleLogic string

const (
	LogicAND RuleLogic = "AND"
	LogicOR  RuleLogic = "OR"
)

type AggregationConfig struct {
	GroupBy   string `yaml:"group_by"`
	Threshold int    `yaml:"threshold"`
	Window    string `yaml:"window"`
	Duration  time.Duration
}

type Rule struct {
	ID          string             `yaml:"id"`
	Name        string             `yaml:"name"`
	Description string             `yaml:"description"`
	Severity    string             `yaml:"severity"`
	Tags        []string           `yaml:"tags"`
	Sources     []string           `yaml:"sources"`
	Logic       RuleLogic          `yaml:"logic"`
	Conditions  []RuleCondition    `yaml:"conditions"`
	Aggregation *AggregationConfig `yaml:"aggregation,omitempty"`
}

type ruleFile struct {
	Rules []Rule `yaml:"rules"`
}

var reRuleID = regexp.MustCompile(`^[A-Z][A-Z0-9-]{2,39}$`)
var reFieldName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

func LoadRules(paths []string) ([]*Rule, error) {
	ids := map[string]string{}
	var all []*Rule
	var errs []error

	for _, path := range paths {
		rules, err := loadRuleFile(path)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", path, err))
			continue
		}
		for _, r := range rules {
			if existing, ok := ids[r.ID]; ok {
				errs = append(errs, fmt.Errorf("%w: %s (conflict in %s and %s)", ErrRuleIDConflict, r.ID, existing, path))
				continue
			}
			ids[r.ID] = path
			all = append(all, r)
		}
	}
	if len(errs) > 0 {
		return all, errors.Join(errs...)
	}
	return all, nil
}

func loadRuleFile(path string) ([]*Rule, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading rule file: %w", err)
	}

	var rf ruleFile
	if err := yaml.Unmarshal(data, &rf); err != nil {
		return nil, fmt.Errorf("parsing rule file: %w", err)
	}

	var rules []*Rule
	var errs []error
	for i := range rf.Rules {
		r := &rf.Rules[i]
		if err := validateRule(r); err != nil {
			errs = append(errs, fmt.Errorf("rule %q: %w", r.ID, err))
			continue
		}
		if r.Logic == "" {
			r.Logic = LogicAND
		}
		rules = append(rules, r)
	}
	if len(errs) > 0 {
		return rules, errors.Join(errs...)
	}
	return rules, nil
}

func LoadRulesFromDir(dir string) ([]*Rule, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var paths []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		ext := filepath.Ext(e.Name())
		if ext == ".yaml" || ext == ".yml" {
			paths = append(paths, filepath.Join(dir, e.Name()))
		}
	}
	return LoadRules(paths)
}

func validateRule(r *Rule) error {
	if !reRuleID.MatchString(r.ID) {
		return fmt.Errorf("%w: invalid id %q (must match ^[A-Z][A-Z0-9-]{2,39}$)", ErrRuleInvalid, r.ID)
	}
	if r.Name == "" || len(r.Name) > 100 {
		return fmt.Errorf("%w: name must be non-empty and ≤100 chars", ErrRuleInvalid)
	}
	switch r.Severity {
	case "info", "low", "medium", "high", "critical":
	default:
		return fmt.Errorf("%w: invalid severity %q", ErrRuleInvalid, r.Severity)
	}
	if r.Logic != "" && r.Logic != LogicAND && r.Logic != LogicOR {
		return fmt.Errorf("%w: invalid logic %q", ErrRuleInvalid, r.Logic)
	}
	if len(r.Conditions) == 0 {
		return fmt.Errorf("%w: at least one condition required", ErrRuleInvalid)
	}
	for i, c := range r.Conditions {
		if !reFieldName.MatchString(c.Field) {
			return fmt.Errorf("%w: condition[%d] invalid field %q", ErrRuleInvalid, i, c.Field)
		}
		if !validOperators[c.Operator] {
			return fmt.Errorf("%w: condition[%d] invalid operator %q", ErrRuleInvalid, i, c.Operator)
		}
		if c.Operator == OpMatchesRegex {
			if _, err := regexp.Compile(c.Value); err != nil {
				return fmt.Errorf("%w: condition[%d] invalid regex %q: %w", ErrRuleInvalid, i, c.Value, err)
			}
		}
	}
	if r.Aggregation != nil {
		if r.Aggregation.Threshold < 2 {
			return fmt.Errorf("%w: aggregation threshold must be ≥2", ErrRuleInvalid)
		}
		d, err := time.ParseDuration(r.Aggregation.Window)
		if err != nil {
			return fmt.Errorf("%w: invalid aggregation window %q: %w", ErrRuleInvalid, r.Aggregation.Window, err)
		}
		r.Aggregation.Duration = d
	}
	return nil
}

func CompileRegexes(rules []*Rule, timeout time.Duration) (map[string]*regexp.Regexp, error) {
	compiled := make(map[string]*regexp.Regexp)
	for _, r := range rules {
		for i, c := range r.Conditions {
			if c.Operator != OpMatchesRegex {
				continue
			}
			key := fmt.Sprintf("%s:%d", r.ID, i)
			re, err := compileWithTimeout(c.Value, timeout)
			if err != nil {
				return nil, fmt.Errorf("regex compile %s: %w", key, err)
			}
			compiled[key] = re
		}
	}
	return compiled, nil
}

func compileWithTimeout(pattern string, timeout time.Duration) (*regexp.Regexp, error) {
	type result struct {
		re  *regexp.Regexp
		err error
	}
	ch := make(chan result, 1)
	go func() {
		re, err := regexp.Compile(pattern)
		ch <- result{re, err}
	}()
	select {
	case r := <-ch:
		return r.re, r.err
	case <-time.After(timeout):
		return nil, fmt.Errorf("regex compilation timed out (possible ReDoS): %q", pattern)
	}
}

func LookupSeverity(s string) int {
	switch s {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func MergeTags(a, b []string) []string {
	set := make(map[string]struct{}, len(a)+len(b))
	for _, t := range a {
		set[t] = struct{}{}
	}
	for _, t := range b {
		set[t] = struct{}{}
	}
	out := make([]string, 0, len(set))
	for t := range set {
		out = append(out, t)
	}
	stringsSorted(out)
	return out
}

func stringsSorted(s []string) {
	for i := 0; i < len(s); i++ {
		for j := i + 1; j < len(s); j++ {
			if s[i] > s[j] {
				s[i], s[j] = s[j], s[i]
			}
		}
	}
}
