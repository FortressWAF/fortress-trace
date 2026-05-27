// File: internal/parser/parser.go
package parser

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/fortress-trace/fortress-trace/internal/timeline"
)

var (
	ErrNoParserFound = errors.New("no parser found for file")
	ErrPathEscape    = errors.New("path traversal detected")
	ErrFileTooLarge  = errors.New("file exceeds maximum size")
)

const maxFileSize int64 = 10 * 1024 * 1024 * 1024
const maxLineLen = 1 * 1024 * 1024

type LogParser interface {
	Name() string
	CanParse(path string) bool
	Parse(ctx context.Context, path string, out chan<- *timeline.Event, errs chan<- error)
}

var registry = map[string]LogParser{}

func Register(p LogParser) {
	name := p.Name()
	if _, ok := registry[name]; ok {
		panic(fmt.Sprintf("parser %q already registered", name))
	}
	registry[name] = p
}

func Detect(path string) (LogParser, error) {
	for _, p := range registry {
		if p.CanParse(path) {
			return p, nil
		}
	}
	return nil, fmt.Errorf("%w: %s", ErrNoParserFound, path)
}

func Names() []string {
	names := make([]string, 0, len(registry))
	for n := range registry {
		names = append(names, n)
	}
	return names
}

func ResolvePath(root, target string) (string, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	absTarget, err := filepath.EvalSymlinks(target)
	if err != nil {
		return "", err
	}
	absTarget, err = filepath.Abs(absTarget)
	if err != nil {
		return "", err
	}
	if !hasPrefix(absTarget, absRoot) {
		return "", fmt.Errorf("%w: %s escapes %s", ErrPathEscape, target, root)
	}
	return absTarget, nil
}

func hasPrefix(s, prefix string) bool {
	return len(s) >= len(prefix) && s[:len(prefix)] == prefix
}

func CheckFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.IsDir() {
		return fmt.Errorf("%q is a directory, not a file", path)
	}
	if info.Size() > maxFileSize {
		return ErrFileTooLarge
	}
	return nil
}

func OpenAndScan(ctx context.Context, path string, fn func(line string, lineNum int) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), maxLineLen)

	lineNum := 0
	for scanner.Scan() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		lineNum++
		line := scanner.Text()
		if len(line) == 0 {
			continue
		}
		if err := fn(line, lineNum); err != nil {
			return err
		}
	}

	if err := scanner.Err(); err != nil {
		if err == bufio.ErrTooLong {
			return fmt.Errorf("line %d exceeds max length of %d bytes", lineNum, maxLineLen)
		}
		if err != io.EOF {
			return err
		}
	}
	return nil
}

func ParseWithFallbackTimestamp(ctx context.Context, path string, timezone *time.Location) (time.Time, error) {
	info, err := os.Stat(path)
	if err != nil {
		return time.Time{}, ctx.Err()
	}
	return info.ModTime().In(timezone), nil
}
