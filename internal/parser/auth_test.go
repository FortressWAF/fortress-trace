// File: internal/parser/auth_test.go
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

func TestAuthCanParse(t *testing.T) {
	p := &authParser{}
	cases := []struct {
		name string
		path string
		want bool
	}{
		{"auth.log", "/var/log/auth.log", true},
		{"secure", "/var/log/secure", true},
		{"authlog", "/var/log/authlog", true},
		{"not auth", "/var/log/syslog", false},
		{"random", "/tmp/test.txt", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, p.CanParse(tc.path))
		})
	}
}

func TestAuthParseAccepted(t *testing.T) {
	line := `Jan 15 10:02:01 server sshd[1234]: Accepted publickey for root from 192.168.1.100 port 54331 ssh2: RSA SHA256:abc123def456`
	e := parseAuthLine(line, time.UTC)
	require.NotNil(t, e)
	assert.Equal(t, timeline.SourceAuth, e.Source)
	assert.Equal(t, "accepted", e.Fields["ssh_event"])
	assert.Equal(t, "publickey", e.Fields["auth_method"])
	assert.Equal(t, "root", e.Fields["username"])
	assert.Equal(t, "192.168.1.100", e.Fields["source_ip"])
	assert.Equal(t, "54331", e.Fields["source_port"])
	assert.Equal(t, "RSA SHA256:abc123def456", e.Fields["ssh_key_fingerprint"])
}

func TestAuthParseFailed(t *testing.T) {
	line := `Jan 15 10:00:01 server sshd[1234]: Failed password for root from 192.168.1.100 port 54321 ssh2`
	e := parseAuthLine(line, time.UTC)
	require.NotNil(t, e)
	assert.Equal(t, "failed", e.Fields["ssh_event"])
	assert.Equal(t, "password", e.Fields["auth_method"])
	assert.Equal(t, "root", e.Fields["username"])
	assert.Equal(t, "192.168.1.100", e.Fields["source_ip"])
	assert.Equal(t, "54321", e.Fields["source_port"])
}

func TestAuthParseInvalidUser(t *testing.T) {
	line := `Jan 15 10:01:15 server sshd[1234]: Invalid user admin from 10.0.0.50 port 60123`
	e := parseAuthLine(line, time.UTC)
	require.NotNil(t, e)
	assert.Equal(t, "invalid_user", e.Fields["ssh_event"])
	assert.Equal(t, "admin", e.Fields["username"])
	assert.Equal(t, "10.0.0.50", e.Fields["source_ip"])
}

func TestAuthParseDisconnect(t *testing.T) {
	line := `Jan 15 10:02:05 server sshd[1234]: Received disconnect from 192.168.1.100: 11: disconnected by user`
	e := parseAuthLine(line, time.UTC)
	require.NotNil(t, e)
	assert.Equal(t, "disconnect", e.Fields["ssh_event"])
	assert.Equal(t, "192.168.1.100", e.Fields["source_ip"])
}

func TestAuthParseConnectionClosed(t *testing.T) {
	line := `Jan 15 10:02:10 server sshd[1234]: Connection closed by 192.168.1.100 port 54331`
	e := parseAuthLine(line, time.UTC)
	require.NotNil(t, e)
	assert.Equal(t, "connection_closed", e.Fields["ssh_event"])
	assert.Equal(t, "192.168.1.100", e.Fields["source_ip"])
}

func TestAuthParseSudoDenied(t *testing.T) {
	line := `Jan 15 10:06:00 server sudo: alice : user NOT in sudoers; TTY=pts/1 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt-get install nmap`
	e := parseAuthLine(line, time.UTC)
	require.NotNil(t, e)
	assert.Equal(t, "alice", e.Fields["sudo_user"])
	assert.Equal(t, "denied", e.Fields["sudo_result"])
}

func TestAuthParseSudoAllowed(t *testing.T) {
	line := `Jan 15 10:05:00 server sudo: john : TTY=pts/0 ; PWD=/home/john ; USER=root ; COMMAND=/bin/su -`
	e := parseAuthLine(line, time.UTC)
	require.NotNil(t, e)
	assert.Equal(t, "john", e.Fields["sudo_user"])
	assert.Equal(t, "allowed", e.Fields["sudo_result"])
}

func TestAuthParseSuToRoot(t *testing.T) {
	line := `Jan 15 10:05:30 server su: (to root) john on pts/0`
	e := parseAuthLine(line, time.UTC)
	require.NotNil(t, e)
	assert.Equal(t, "success", e.Fields["su_result"])
	assert.Equal(t, "root", e.Fields["su_to_user"])
	assert.Equal(t, "john", e.Fields["su_from_user"])
}

func TestAuthParseUserAdd(t *testing.T) {
	line := `Jan 15 10:07:00 server useradd[2345]: new user: name=backdoor, UID=1002, GID=1001, home=/home/backdoor, shell=/bin/bash`
	e := parseAuthLine(line, time.UTC)
	require.NotNil(t, e)
	assert.Equal(t, "backdoor", e.Fields["useradd_username"])
	assert.Equal(t, "1002", e.Fields["useradd_uid"])
	assert.Equal(t, "1001", e.Fields["useradd_gid"])
}

func TestAuthParsePAMFailure(t *testing.T) {
	line := `Jan 15 10:12:00 server sshd[1234]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.168.3.50 user=alice`
	e := parseAuthLine(line, time.UTC)
	require.NotNil(t, e)
	assert.Equal(t, "pam_unix", e.Fields["pam_module"])
	assert.Equal(t, "failure", e.Fields["pam_result"])
	assert.Equal(t, "192.168.3.50", e.Fields["source_ip"])
	assert.Equal(t, "alice", e.Fields["username"])
}

func TestAuthParseMalformed(t *testing.T) {
	lines := []string{
		"",
		"random gibberish",
		"Jan 15 10:00:00 server unknown: something",
	}
	for _, line := range lines {
		t.Run(line, func(t *testing.T) {
			e := parseAuthLine(line, time.UTC)
			assert.Nil(t, e)
		})
	}
}

func TestAuthParseMessageField(t *testing.T) {
	line := `Jan 15 10:07:00 server useradd[2345]: new user: name=backdoor, UID=1002, GID=1001`
	e := parseAuthLine(line, time.UTC)
	require.NotNil(t, e)
	assert.Contains(t, e.Fields["message"], "new user: name=backdoor")
}

func TestAuthParseSudoMessage(t *testing.T) {
	line := `Jan 15 10:06:00 server sudo: alice : user NOT in sudoers; TTY=pts/1 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt-get install nmap`
	e := parseAuthLine(line, time.UTC)
	require.NotNil(t, e)
	assert.Contains(t, e.Fields["message"], "user NOT in sudoers")
}

func TestAuthParseSample(t *testing.T) {
	p := &authParser{}
	out := make(chan *timeline.Event, 100)
	errs := make(chan error, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	go p.Parse(ctx, "../../testdata/sample_auth.log", out, errs)

	var events []*timeline.Event
	for e := range out {
		events = append(events, e)
	}
	assert.GreaterOrEqual(t, len(events), 30)
}

func TestAuthParseWhitespaceOnly(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "auth.log.whitespace")
	require.NoError(t, os.WriteFile(path, []byte("   \n\n  \n"), 0644))

	p := &authParser{}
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

func TestAuthParseContextCancel(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cancel.auth")
	var b []byte
	for i := 0; i < 1000; i++ {
		b = append(b, []byte("Jan 15 10:00:01 server sshd: test\n")...)
	}
	require.NoError(t, os.WriteFile(path, b, 0644))

	p := &authParser{}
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
