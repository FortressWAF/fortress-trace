// File: internal/config/config.go
package config

import (
	"fmt"
	"time"
)

type Config struct {
	Timezone  string
	Severity  string
	Output    string
	RulesDirs []string
	NoBuiltin bool
	Workers   int
	Debug     bool
	Paths     []string
}

var validSeverities = map[string]bool{
	"info": true, "low": true, "medium": true,
	"high": true, "critical": true,
}

var validOutputs = map[string]bool{
	"terminal": true, "json": true, "csv": true,
}

func Validate(cfg *Config) error {
	if cfg.Workers < 1 || cfg.Workers > 32 {
		return fmt.Errorf("workers must be between 1 and 32, got %d", cfg.Workers)
	}
	if _, err := time.LoadLocation(cfg.Timezone); err != nil {
		return fmt.Errorf("invalid timezone %q: %w", cfg.Timezone, err)
	}
	if !validSeverities[cfg.Severity] {
		return fmt.Errorf("invalid severity %q: must be one of info/low/medium/high/critical", cfg.Severity)
	}
	if !validOutputs[cfg.Output] {
		return fmt.Errorf("invalid output format %q: must be one of terminal/json/csv", cfg.Output)
	}
	return nil
}

func (c *Config) TimeLocation() *time.Location {
	loc, err := time.LoadLocation(c.Timezone)
	if err != nil {
		return time.UTC
	}
	return loc
}

func SeverityLevel(s string) int {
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
