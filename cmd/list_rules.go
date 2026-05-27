// File: cmd/list_rules.go
package cmd

import (
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"github.com/fortress-trace/fortress-trace/internal/engine"
)

var listRulesFormat string

var listRulesCmd = &cobra.Command{
	Use:   "list",
	Short: "List all loaded rules",
	Long:  `Display all loaded detection rules with their metadata.`,
	RunE:  runListRules,
}

var rulesCmd = &cobra.Command{
	Use:   "rules",
	Short: "Manage detection rules",
}

func init() {
	listRulesCmd.Flags().StringVar(&listRulesFormat, "format", "terminal", "Output format (terminal/json)")
	rulesCmd.AddCommand(listRulesCmd)
	rootCmd.AddCommand(rulesCmd)
}

func runListRules(cmd *cobra.Command, args []string) error {
	var rules []*engine.Rule

	if !cfgNoBuiltin {
		builtin, err := engine.LoadBuiltinRules()
		if err != nil {
			return fmt.Errorf("loading builtin rules: %w", err)
		}
		rules = append(rules, builtin...)
	}

	for _, dir := range cfgRules {
		loaded, err := engine.LoadRulesFromDir(dir)
		if err != nil {
			return fmt.Errorf("loading rules from %s: %w", dir, err)
		}
		rules = append(rules, loaded...)
	}

	switch listRulesFormat {
	case "json":
		return printRulesJSON(rules)
	default:
		return printRulesTable(rules)
	}
}

func printRulesTable(rules []*engine.Rule) error {
	w := os.Stdout
	_, _ = fmt.Fprintf(w, "%-24s %-48s %-10s %-20s %s\n", "ID", "Name", "Severity", "Sources", "Tags")
	_, _ = fmt.Fprintf(w, "%s\n", strings.Repeat("-", 120))
	for _, r := range rules {
		srcs := strings.Join(r.Sources, ",")
		if srcs == "" {
			srcs = "*"
		}
		tagCount := len(r.Tags)
		_, _ = fmt.Fprintf(w, "%-24s %-48s %-10s %-20s %d\n", r.ID, truncateStr(r.Name, 46), r.Severity, srcs, tagCount)
	}
	return nil
}

func printRulesJSON(rules []*engine.Rule) error {
	fmt.Fprintf(os.Stdout, "[")
	for i, r := range rules {
		if i > 0 {
			fmt.Fprintf(os.Stdout, ",")
		}
		fmt.Fprintf(os.Stdout, "\n  {\"id\":%q,\"name\":%q,\"severity\":%q,\"sources\":%q,\"tags\":%d}",
			r.ID, r.Name, r.Severity, strings.Join(r.Sources, ","), len(r.Tags))
	}
	fmt.Fprintf(os.Stdout, "\n]\n")
	return nil
}

func truncateStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}
