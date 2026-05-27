// File: cmd/scan.go
package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/spf13/cobra"
	"github.com/fortress-trace/fortress-trace/internal/config"
	"github.com/fortress-trace/fortress-trace/internal/engine"
	"github.com/fortress-trace/fortress-trace/internal/output"
	"github.com/fortress-trace/fortress-trace/internal/parser"
	"github.com/fortress-trace/fortress-trace/internal/timeline"
)

var scanCmd = &cobra.Command{
	Use:   "scan [flags] <path> [<path>...]",
	Short: "Scan log files for threats",
	Long: `Scan one or more log files or directories for threats.
Recognized log files are automatically detected and parsed.
Exit codes: 0 = success, 1 = fatal error, 2 = critical findings found.`,
	Args: cobra.MinimumNArgs(1),
	RunE: runScan,
}

func init() {
	rootCmd.AddCommand(scanCmd)
}

func runScan(cmd *cobra.Command, args []string) error {
	cfg := &config.Config{
		Timezone:  cfgTimezone,
		Severity:  cfgSeverity,
		Output:    cfgOutput,
		RulesDirs: cfgRules,
		NoBuiltin: cfgNoBuiltin,
		Workers:   cfgWorkers,
		Debug:     cfgDebug,
		Paths:     args,
	}

	if err := config.Validate(cfg); err != nil {
		return fmt.Errorf("invalid config: %w", err)
	}

	fileList, err := collectFiles(cfg.Paths)
	if err != nil {
		return fmt.Errorf("collecting files: %w", err)
	}

	if len(fileList) == 0 {
		return fmt.Errorf("no parsable log files found in specified paths")
	}

	ctx := context.WithValue(context.Background(), "timezone", cfg.Timezone)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	tl := &timeline.Timeline{}
	eventCh := make(chan *timeline.Event, 1000)
	errCh := make(chan error, 100)

	var parseWg sync.WaitGroup
	var fwdWg sync.WaitGroup
	sem := make(chan struct{}, cfg.Workers)

	for _, path := range fileList {
		parseWg.Add(1)
		sem <- struct{}{}
		go func(p string) {
			defer parseWg.Done()
			defer func() { <-sem }()

			par, err := parser.Detect(p)
			if err != nil {
				errCh <- fmt.Errorf("detect parser for %s: %w", p, err)
				return
			}

			localOut := make(chan *timeline.Event)
			localErr := make(chan error)

			fwdWg.Add(1)
			go func() {
				defer fwdWg.Done()
				for e := range localOut {
					select {
					case eventCh <- e:
					case <-ctx.Done():
						return
					}
				}
			}()

			go func() {
				for e := range localErr {
					select {
					case errCh <- e:
					case <-ctx.Done():
						return
					}
				}
			}()

			par.Parse(ctx, p, localOut, localErr)
		}(path)
	}

	go func() {
		parseWg.Wait()
		fwdWg.Wait()
		close(eventCh)
		close(errCh)
	}()

	go func() {
		for err := range errCh {
			if cfg.Debug {
				fmt.Fprintf(os.Stderr, "DEBUG: %v\n", err)
			}
		}
	}()

	for e := range eventCh {
		tl.Add(e)
	}

	tl.Sort()

	var rules []*engine.Rule
	if !cfg.NoBuiltin {
		builtin, err := engine.LoadBuiltinRules()
		if err != nil && cfg.Debug {
			fmt.Fprintf(os.Stderr, "DEBUG: loading builtin rules: %v\n", err)
		}
		rules = append(rules, builtin...)
	}

	for _, dir := range cfg.RulesDirs {
		loaded, err := engine.LoadRulesFromDir(dir)
		if err != nil && cfg.Debug {
			fmt.Fprintf(os.Stderr, "DEBUG: loading rules from %s: %v\n", dir, err)
		}
		rules = append(rules, loaded...)
	}

	eng, err := engine.NewEngine(rules)
	if err != nil {
		return fmt.Errorf("creating engine: %w", err)
	}

	sevLevel := config.SeverityLevel(cfg.Severity)
	for _, e := range tl.Events() {
		matched := eng.Evaluate(e)
		if len(matched) > 0 {
			highest := -1
			for _, r := range matched {
				e.MatchedRules = append(e.MatchedRules, r.ID)
				lvl := engine.LookupSeverity(r.Severity)
				if lvl > highest {
					highest = lvl
				}
				e.Tags = engine.MergeTags(e.Tags, r.Tags)
			}
			e.Severity = timeline.Severity(highest)
		}
	}

	filtered := tl.Filter(timeline.Severity(sevLevel))
	stats := tl.Stats()

	var formatter output.Formatter
	switch cfg.Output {
	case "json":
		formatter = &output.JSONFormatter{}
	case "csv":
		formatter = &output.CSVFormatter{}
	default:
		formatter = output.NewTerminalFormatter()
	}

	if err := formatter.Format(os.Stdout, filtered, stats); err != nil {
		return fmt.Errorf("output: %w", err)
	}

	if stats.BySeverity[timeline.SeverityCritical] > 0 {
		os.Exit(2)
	}

	return nil
}

func collectFiles(paths []string) ([]string, error) {
	var files []string
	var errs []error

	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			errs = append(errs, fmt.Errorf("cannot access %q: %w", p, err))
			continue
		}
		if !info.IsDir() {
			if err := parser.CheckFile(p); err != nil {
				errs = append(errs, fmt.Errorf("skipping %q: %w", p, err))
				continue
			}
			_, detectErr := parser.Detect(p)
			if detectErr != nil {
				if cfgDebug {
					fmt.Fprintf(os.Stderr, "DEBUG: unrecognized file %q, skipping\n", p)
				}
				continue
			}
			files = append(files, p)
			continue
		}

		dirFiles, dirErrs := scanDirectory(p)
		if len(dirErrs) > 0 {
			errs = append(errs, dirErrs...)
		}
		files = append(files, dirFiles...)
	}

	return files, errors.Join(errs...)
}

func scanDirectory(root string) ([]string, []error) {
	var files []string
	var errs []error

	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, []error{err}
	}

	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, []error{err}
	}

	for _, e := range entries {
		if e.IsDir() {
			subEntries, err := os.ReadDir(filepath.Join(root, e.Name()))
			if err != nil {
				continue
			}
			for _, se := range subEntries {
				if se.IsDir() {
					continue
				}
				fp := filepath.Join(root, e.Name(), se.Name())
				if err := addFileIfValid(absRoot, fp, &files); err != nil {
					errs = append(errs, err)
				}
			}
			continue
		}
		fp := filepath.Join(root, e.Name())
		if err := addFileIfValid(absRoot, fp, &files); err != nil {
			errs = append(errs, err)
		}
	}

	return files, errs
}

func addFileIfValid(root, fp string, files *[]string) error {
	resolved, err := parser.ResolvePath(root, fp)
	if err != nil {
		return fmt.Errorf("skipping %q: %w", fp, err)
	}
	if err := parser.CheckFile(resolved); err != nil {
		return fmt.Errorf("skipping %q: %w", fp, err)
	}
	_, detectErr := parser.Detect(resolved)
	if detectErr != nil {
		if cfgDebug {
			fmt.Fprintf(os.Stderr, "DEBUG: unrecognized file %q, skipping\n", resolved)
		}
		return nil
	}
	*files = append(*files, resolved)
	return nil
}
