// File: internal/parser/syslog_test.go
package parser

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/fortress-trace/fortress-trace/internal/timeline"
)

func TestSyslogCanParse(t *testing.T) {
	p := &syslogParser{}
	cases := []struct {
		name string
		path string
		want bool
	}{
		{"syslog file", "/var/log/syslog", true},
		{"syslog in name", "/tmp/syslog.1", true},
		{"log extension", "/tmp/test.log", true},
		{"not syslog", "/tmp/test.txt", false},
		{"auth log", "/var/log/auth.log", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, p.CanParse(tc.path))
		})
	}
}

func TestSyslogParse(t *testing.T) {
	assert.NotNil(t, registry["syslog"])
}

func TestSyslogParseRFC3164(t *testing.T) {
	line := `<34>Jan 15 10:00:01 server sshd[1234]: Failed password for root from 192.168.1.100 port 54321 ssh2`
	e := parseSyslogLine(line, time.UTC)
	require.NotNil(t, e)
	assert.Equal(t, timeline.SourceSyslog, e.Source)
	assert.Equal(t, "auth", e.Fields["facility"])
	assert.Equal(t, "crit", e.Fields["severity_label"])
	assert.Equal(t, "server", e.Fields["hostname"])
	assert.Equal(t, "sshd", e.Fields["program"])
	assert.Equal(t, "1234", e.Fields["pid"])
	assert.Contains(t, e.Fields["message"], "Failed password")
}

func TestSyslogParseRFC5424(t *testing.T) {
	line := `<34>1 2024-01-15T10:00:01.123Z server sshd 1234 - [example@1234 key="val"] Failed password`
	e := parseSyslogLine(line, time.UTC)
	require.NotNil(t, e)
	assert.Equal(t, "sshd", e.Fields["program"])
	assert.Equal(t, "1234", e.Fields["pid"])
	assert.Contains(t, e.Fields["message"], "Failed password")
}

func TestSyslogParseNoPri(t *testing.T) {
	line := `Jan 15 10:00:01 server sshd[1234]: Test message`
	e := parseSyslogLine(line, time.UTC)
	require.NotNil(t, e)
	assert.Equal(t, "server", e.Fields["hostname"])
	assert.Equal(t, "sshd", e.Fields["program"])
	assert.Equal(t, "1234", e.Fields["pid"])
	assert.Equal(t, "Test message", e.Fields["message"])
}

func TestSyslogParseMalformed(t *testing.T) {
	lines := []string{
		"",
		"random gibberish",
		"<abc>invalid priority",
	}
	for _, line := range lines {
		t.Run(line, func(t *testing.T) {
			e := parseSyslogLine(line, time.UTC)
			assert.Nil(t, e)
		})
	}
}

func TestSyslogParseEmptyFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "empty.log")
	require.NoError(t, os.WriteFile(path, []byte{}, 0644))

	p := &syslogParser{}
	require.True(t, p.CanParse(path))

	out := make(chan *timeline.Event, 10)
	errs := make(chan error, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	go p.Parse(ctx, path, out, errs)

	n := 0
	for range out {
		n++
	}
	assert.Equal(t, 0, n)
}

func TestSyslogParseWhitespaceOnly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "whitespace.log")
	require.NoError(t, os.WriteFile(path, []byte("   \n\n  \t  \n"), 0644))

	p := &syslogParser{}
	out := make(chan *timeline.Event, 10)
	errs := make(chan error, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	go p.Parse(ctx, path, out, errs)

	n := 0
	for range out {
		n++
	}
	// whitespace-only lines get parse_error events; empty lines are skipped
	assert.Equal(t, 2, n)
}

func TestSyslogParseContextCancel(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cancel.log")
	var data []byte
	for i := 0; i < 1000; i++ {
		data = append(data, []byte("Jan 15 10:00:01 server test: line\n")...)
	}
	require.NoError(t, os.WriteFile(path, data, 0644))

	p := &syslogParser{}
	out := make(chan *timeline.Event, 1000)
	errs := make(chan error, 10)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	go p.Parse(ctx, path, out, errs)

	n := 0
	for range out {
		n++
	}
	assert.Equal(t, 0, n)
}

func TestSyslogParseSample(t *testing.T) {
	p := &syslogParser{}
	out := make(chan *timeline.Event, 100)
	errs := make(chan error, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	go p.Parse(ctx, "../../testdata/sample_syslog", out, errs)

	var events []*timeline.Event
	for e := range out {
		events = append(events, e)
	}
	assert.Greater(t, len(events), 0)
}
