// File: cmd/root.go
package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var (
	cfgTimezone string
	cfgSeverity string
	cfgOutput   string
	cfgRules    []string
	cfgNoBuiltin bool
	cfgWorkers  int
	cfgDebug    bool

	commitSHA string
	buildDate string
)

var rootCmd = &cobra.Command{
	Use:   "fortress-trace",
	Short: "Offline log analysis and threat detection tool for blue teams",
	Long: `fortress-trace is a cross-platform, offline, single-binary log analysis
and threat detection tool for blue teams. It parses log files from multiple
sources, correlates events across sources, and detects IOCs using a rule engine.
No data ever leaves your machine.`,
}

func Execute(sha, date string) {
	commitSHA = sha
	buildDate = date
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func init() {
	rootCmd.PersistentFlags().StringVarP(&cfgTimezone, "timezone", "z", "UTC", "IANA timezone name")
	rootCmd.PersistentFlags().StringVarP(&cfgSeverity, "severity", "s", "info", "Minimum severity filter (info/low/medium/high/critical)")
	rootCmd.PersistentFlags().StringVarP(&cfgOutput, "output", "o", "terminal", "Output format (terminal/json/csv)")
	rootCmd.PersistentFlags().StringArrayVarP(&cfgRules, "rules", "r", nil, "Path to additional rules directory (can be specified multiple times)")
	rootCmd.PersistentFlags().BoolVar(&cfgNoBuiltin, "no-builtin", false, "Disable built-in rules")
	rootCmd.PersistentFlags().IntVarP(&cfgWorkers, "workers", "w", 4, "Number of concurrent parser goroutines (1-32)")
	rootCmd.PersistentFlags().BoolVar(&cfgDebug, "debug", false, "Enable debug logging to stderr")
}
