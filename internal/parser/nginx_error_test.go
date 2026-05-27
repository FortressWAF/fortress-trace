// File: internal/parser/nginx_error_test.go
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

func TestNginxErrorCanParse(t *testing.T) {
	p := &nginxErrorParser{}
	cases := []struct {
		name string
		path string
		want bool
	}{
		{"error.log", "/var/log/nginx/error.log", true},
		{"error_log", "/var/log/nginx/error_log", true},
		{"not error", "/var/log/nginx/access.log", false},
		{"random", "/tmp/test.txt", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, p.CanParse(tc.path))
		})
	}
}

func TestNginxErrorParse(t *testing.T) {
	line := `2024/01/15 09:00:00 [error] 1234#5678: *1 connect() failed (111: Connection refused) while connecting to upstream, client: 192.168.1.10, server: example.com, request: "GET /api/backend HTTP/1.1", upstream: "http://127.0.0.1:8080/api/backend", host: "example.com"`
	e := parseErrorLine(line)
	require.NotNil(t, e)
	assert.Equal(t, timeline.SourceNginxError, e.Source)
	assert.Equal(t, "error", e.Fields["level"])
	assert.Equal(t, "1234", e.Fields["pid"])
	assert.Equal(t, "5678", e.Fields["tid"])
	assert.Equal(t, "1", e.Fields["cid"])
	assert.Equal(t, "192.168.1.10", e.Fields["client_ip"])
	assert.Equal(t, "example.com", e.Fields["server"])
	assert.Contains(t, e.Fields["request"], "GET /api/backend")
	assert.Contains(t, e.Fields["upstream"], "http://127.0.0.1:8080")
	assert.Equal(t, "example.com", e.Fields["host"])
}

func TestNginxErrorParseOpenFailed(t *testing.T) {
	line := `2024/01/15 09:00:05 [error] 1234#5678: *2 open() "/var/www/html/notfound.html" failed (2: No such file or directory), client: 192.168.1.10, server: example.com`
	e := parseErrorLine(line)
	require.NotNil(t, e)
	assert.Equal(t, "error", e.Fields["level"])
	assert.Contains(t, e.Fields["message"], "open()")
}

func TestNginxErrorParseCritLevel(t *testing.T) {
	line := `2024/01/15 09:05:05 [crit] 1234#5678: *5 SSL handshake failed, client: 203.0.113.50, server: example.com`
	e := parseErrorLine(line)
	require.NotNil(t, e)
	assert.Equal(t, "crit", e.Fields["level"])
	assert.Equal(t, "203.0.113.50", e.Fields["client_ip"])
}

func TestNginxErrorParseMalformed(t *testing.T) {
	lines := []string{
		"",
		"random gibberish",
		"2024/01/15 [bad] format",
	}
	for _, line := range lines {
		t.Run(line, func(t *testing.T) {
			e := parseErrorLine(line)
			assert.Nil(t, e)
		})
	}
}

func TestNginxErrorParseSample(t *testing.T) {
	p := &nginxErrorParser{}
	out := make(chan *timeline.Event, 50)
	errs := make(chan error, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	go p.Parse(ctx, "../../testdata/sample_nginx_error.log", out, errs)

	var events []*timeline.Event
	for e := range out {
		events = append(events, e)
	}
	assert.GreaterOrEqual(t, len(events), 18)
}

func TestNginxErrorParseContextCancel(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cancel.err")
	var data []byte
	for i := 0; i < 1000; i++ {
		data = append(data, []byte(`2024/01/15 09:00:00 [error] 1234#5678: *1 test message, client: 10.0.0.1, server: example.com\n`)...)
	}
	require.NoError(t, os.WriteFile(path, data, 0644))

	p := &nginxErrorParser{}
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
