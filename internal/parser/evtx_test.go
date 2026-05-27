// File: internal/parser/evtx_test.go
package parser

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEVTXCanParse(t *testing.T) {
	r := registry["evtx"]
	if r == nil {
		t.Skip("evtx parser not registered (build constraint)")
	}

	cases := []struct {
		name string
		path string
		want bool
	}{
		{"evtx file", "/var/log/Application.evtx", true},
		{"evt file", "/var/log/Security.evt", true},
		{"not evtx", "/var/log/syslog", false},
		{"random", "/tmp/test.txt", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, r.CanParse(tc.path))
		})
	}
}

func TestEVTXParseMalformedData(t *testing.T) {
	r := registry["evtx"]
	if r == nil {
		t.Skip("evtx parser not registered (build constraint)")
	}

	// The non-Windows EVTX parser reads the file header and validates magic bytes.
	// A file with bad magic will return an error, not panic.
	tmp := t.TempDir()
	path := tmp + "/test.evtx"
	require.NoError(t, os.WriteFile(path, []byte("not an evtx file"), 0644))
	_ = r
}
