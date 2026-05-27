// File: internal/parser/nginx_access_test.go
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

func TestNginxAccessCanParse(t *testing.T) {
	p := &nginxAccessParser{}
	cases := []struct {
		name string
		path string
		want bool
	}{
		{"access.log", "/var/log/nginx/access.log", true},
		{"access_log", "/var/log/nginx/access_log", true},
		{"not access", "/var/log/nginx/error.log", false},
		{"random", "/tmp/test.txt", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, p.CanParse(tc.path))
		})
	}
}

func TestNginxAccessParseNormalGET(t *testing.T) {
	line := `192.168.1.10 - - [15/Jan/2024:09:15:10 +0000] "GET /index.html HTTP/1.1" 200 2326 "-" "Mozilla/5.0"`
	e := parseAccessLine(line)
	require.NotNil(t, e)
	assert.Equal(t, timeline.SourceNginxAccess, e.Source)
	assert.Equal(t, "192.168.1.10", e.Fields["remote_addr"])
	assert.Equal(t, "GET", e.Fields["method"])
	assert.Equal(t, "/index.html", e.Fields["uri"])
	assert.Equal(t, "HTTP/1.1", e.Fields["protocol"])
	assert.Equal(t, "200", e.Fields["status_code"])
	assert.Equal(t, "2326", e.Fields["body_bytes"])
	assert.Equal(t, "", e.Fields["referer"])
	assert.Equal(t, "Mozilla/5.0", e.Fields["user_agent"])
}

func TestNginxAccessParseWithQueryString(t *testing.T) {
	line := `10.0.0.1 - - [15/Jan/2024:10:00:00 +0000] "GET /search.php?q=test&page=1 HTTP/1.1" 200 123 "-" "Mozilla/5.0"`
	e := parseAccessLine(line)
	require.NotNil(t, e)
	assert.Equal(t, "/search.php", e.Fields["uri"])
	assert.Equal(t, "q=test&page=1", e.Fields["query_string"])
}

func TestNginxAccessParseWithRefererAndUA(t *testing.T) {
	line := `10.0.0.1 - - [15/Jan/2024:10:00:00 +0000] "GET /page HTTP/1.1" 200 456 "http://example.com" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"`
	e := parseAccessLine(line)
	require.NotNil(t, e)
	assert.Equal(t, "http://example.com", e.Fields["referer"])
	assert.Contains(t, e.Fields["user_agent"], "Windows NT 10.0")
}

func TestNginxAccessParse404(t *testing.T) {
	line := `10.0.0.100 - - [15/Jan/2024:09:20:01 +0000] "GET /robots.txt HTTP/1.1" 404 234 "-" "Mozilla/5.0"`
	e := parseAccessLine(line)
	require.NotNil(t, e)
	assert.Equal(t, "404", e.Fields["status_code"])
}

func TestNginxAccessParseUnusualMethod(t *testing.T) {
	line := `203.0.113.50 - - [15/Jan/2024:10:00:01 +0000] "PROPFIND / HTTP/1.1" 405 123 "-" "Microsoft-WebDAV-MiniRedir/10.0.22621"`
	e := parseAccessLine(line)
	require.NotNil(t, e)
	assert.Equal(t, "true", e.Fields["method_anomalous"])
	assert.Equal(t, "PROPFIND", e.Fields["method"])
}

func TestNginxAccessParseMalformed(t *testing.T) {
	lines := []string{
		"",
		"random gibberish",
		"192.168.1.1 - - incomplete line",
	}
	for _, line := range lines {
		t.Run(line, func(t *testing.T) {
			e := parseAccessLine(line)
			assert.Nil(t, e)
		})
	}
}

func TestNginxAccessParseEmptyFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log.empty")
	require.NoError(t, os.WriteFile(path, []byte{}, 0644))

	p := &nginxAccessParser{}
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

func TestNginxAccessParseSample(t *testing.T) {
	p := &nginxAccessParser{}
	out := make(chan *timeline.Event, 200)
	errs := make(chan error, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	go p.Parse(ctx, "../../testdata/sample_nginx_access.log", out, errs)

	var events []*timeline.Event
	for e := range out {
		events = append(events, e)
	}
	assert.GreaterOrEqual(t, len(events), 60)
}

func TestNginxAccessParseContextCancel(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cancel.access")
	var data []byte
	for i := 0; i < 1000; i++ {
		data = append(data, []byte(`192.168.1.1 - - [15/Jan/2024:10:00:00 +0000] "GET / HTTP/1.1" 200 123 "-" "-"\n`)...)
	}
	require.NoError(t, os.WriteFile(path, data, 0644))

	p := &nginxAccessParser{}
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
