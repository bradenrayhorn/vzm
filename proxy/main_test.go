package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestIsAllowedDestinationAddr(t *testing.T) {
	tests := []struct {
		name    string
		addr    string
		allowed bool
	}{
		{name: "public ipv4", addr: "8.8.8.8", allowed: true},
		{name: "public ipv6", addr: "2606:4700:4700::1111", allowed: true},
		{name: "public ipv4 mapped ipv6", addr: "::ffff:8.8.8.8", allowed: true},
		{name: "public scoped ipv6", addr: "2606:4700:4700::1111%lo0", allowed: false},
		{name: "private ipv4 mapped ipv6", addr: "::ffff:127.0.0.1", allowed: false},
		{name: "deprecated ipv6 site local", addr: "fec0::1", allowed: false},
		{name: "ipv6 documentation", addr: "3fff::1", allowed: false},
		{name: "reserved ipv6 outside global unicast allocation", addr: "4000::1", allowed: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addr := netip.MustParseAddr(tt.addr)
			if got := isAllowedDestinationAddr(addr); got != tt.allowed {
				t.Fatalf("isAllowedDestinationAddr(%s) = %v, want %v", tt.addr, got, tt.allowed)
			}
		})
	}
}

func TestBlockedDestinationPrefixesAreRejected(t *testing.T) {
	for _, prefix := range blockedDestinationPrefixes {
		t.Run(prefix.String(), func(t *testing.T) {
			addr := prefix.Addr()
			if got := isAllowedDestinationAddr(addr); got {
				t.Fatalf("isAllowedDestinationAddr(%s) = true, want false", addr)
			}
		})
	}
}

func TestRejectBlockedDialDestination(t *testing.T) {
	tests := []struct {
		name    string
		network string
		address string
		blocked bool
	}{
		{name: "public ipv4", network: "tcp4", address: "8.8.8.8:443"},
		{name: "public ipv6", network: "tcp6", address: "[2606:4700:4700::1111]:443"},
		{name: "private", network: "tcp4", address: "127.0.0.1:443", blocked: true},
		{name: "scoped", network: "tcp6", address: "[2606:4700:4700::1111%lo0]:443", blocked: true},
		{name: "mapped scoped", network: "tcp6", address: "[::ffff:8.8.8.8%lo0]:443", blocked: true},
		{name: "non tcp", network: "unix", address: "/tmp/socket"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := rejectBlockedDialDestination(context.Background(), tt.network, tt.address, nil)
			if tt.blocked {
				if !errors.Is(err, errBlockedDestination) {
					t.Fatalf("rejectBlockedDialDestination() error = %v, want %v", err, errBlockedDestination)
				}
				return
			}
			if err != nil {
				t.Fatalf("rejectBlockedDialDestination() unexpected error: %v", err)
			}
		})
	}
}

func TestApprovalHeadersForRequest(t *testing.T) {
	r := &http.Request{
		Host: "cache.example",
		Header: http.Header{
			"X-Zed":     {"z"},
			"Accept":    {"application/json", "text/plain"},
			"X-Unicode": {"ok🙂"},
		},
		TransferEncoding: []string{"chunked"},
	}

	got := approvalHeadersForRequest(r)
	want := []approvalHeader{
		{Name: "Host", Value: "cache.example"},
		{Name: "Accept", Value: "application/json"},
		{Name: "Accept", Value: "text/plain"},
		{Name: "Transfer-Encoding", Value: "chunked"},
		{Name: "X-Unicode", Value: `ok\xF0\x9F\x99\x82`},
		{Name: "X-Zed", Value: "z"},
	}

	if len(got) != len(want) {
		t.Fatalf("approvalHeadersForRequest() length = %d, want %d: %#v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("approvalHeadersForRequest()[%d] = %#v, want %#v", i, got[i], want[i])
		}
	}
}

func TestBasicAuthSecretsAreScannedAndSubstituted(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString([]byte("user:{vzm:basic-secret}"))
	r := &http.Request{
		Header: http.Header{
			"Authorization": {"Basic " + encoded},
		},
	}

	inspection := inspectRequestBodyForTest(t, r)
	secrets := findRequestSecrets(r, inspection)
	if len(secrets) != 1 || secrets[0] != (approvalSecret{Name: "basic-secret", Location: secretInAuthorizationHeader}) {
		t.Fatalf("findRequestSecrets() = %#v, want basic-secret in authorizationHeader", secrets)
	}

	applySecretSubstitutions(r, inspection, map[string]string{"basic-secret": "s3cr3t"})
	got := r.Header.Get("Authorization")
	if !strings.HasPrefix(got, "Basic ") {
		t.Fatalf("Authorization header = %q, want Basic auth", got)
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(got, "Basic "))
	if err != nil {
		t.Fatal(err)
	}
	if string(decoded) != "user:s3cr3t" {
		t.Fatalf("decoded Authorization = %q, want %q", decoded, "user:s3cr3t")
	}
}

func TestParseGitProxyPath(t *testing.T) {
	tests := []struct {
		name     string
		path     string
		wantHost string
		wantRepo string
		wantErr  bool
	}{
		{name: "github", path: "/github.com:owner/repo.git", wantHost: "github.com", wantRepo: "owner/repo.git"},
		{name: "gitlab nested", path: "/gitlab.com:group/subgroup/project.git", wantHost: "gitlab.com", wantRepo: "group/subgroup/project.git"},
		{name: "azure", path: "/ssh.dev.azure.com:v3/org/project/repo", wantHost: "ssh.dev.azure.com", wantRepo: "v3/org/project/repo"},
		{name: "ssh config alias", path: "/github-work:owner/repo.git", wantHost: "github-work", wantRepo: "owner/repo.git"},
		{name: "normalizes host", path: "/GitHub.COM.:owner/repo.git", wantHost: "github.com", wantRepo: "owner/repo.git"},
		{name: "rejects ssh url path", path: "/github.com/owner/repo.git", wantErr: true},
		{name: "rejects single segment repo", path: "/github.com:repo.git", wantErr: true},
		{name: "rejects newline", path: "/github.com:owner/repo.git\n", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			host, repo, err := parseGitProxyPath(tt.path)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("parseGitProxyPath() error = nil, want error")
				}
				return
			}
			if err != nil {
				t.Fatalf("parseGitProxyPath() unexpected error: %v", err)
			}
			if host != tt.wantHost || repo != tt.wantRepo {
				t.Fatalf("parseGitProxyPath() = %q, %q; want %q, %q", host, repo, tt.wantHost, tt.wantRepo)
			}
		})
	}
}

func TestResolveGitSSHAddrAllowsPrivateButNotUnsafeDestinations(t *testing.T) {
	tests := []struct {
		host    string
		allowed bool
	}{
		{host: "10.20.30.40", allowed: true},
		{host: "172.20.30.40", allowed: true},
		{host: "192.168.1.20", allowed: true},
		{host: "fd00::20", allowed: true},
		{host: "127.0.0.1"},
		{host: "169.254.1.20"},
		{host: "224.0.0.1"},
	}

	for _, tt := range tests {
		t.Run(tt.host, func(t *testing.T) {
			got, err := resolveGitSSHAddr(tt.host)
			if !tt.allowed {
				if !errors.Is(err, errBlockedDestination) {
					t.Fatalf("resolveGitSSHAddr(%s) error = %v, want %v", tt.host, err, errBlockedDestination)
				}
				return
			}
			if err != nil {
				t.Fatalf("resolveGitSSHAddr(%s) unexpected error: %v", tt.host, err)
			}
			if got != tt.host {
				t.Fatalf("resolveGitSSHAddr(%s) = %q", tt.host, got)
			}
		})
	}
}

func TestParseGitSSHConfig(t *testing.T) {
	output := strings.Join([]string{
		"user git",
		"hostname github.com",
		"port 443",
		"hostkeyalias github.com",
	}, "\n")

	got, err := parseGitSSHConfig(output)
	if err != nil {
		t.Fatalf("parseGitSSHConfig() error: %v", err)
	}
	want := gitSSHConfig{HostName: "github.com", Port: "443", HostKeyAlias: "github.com"}
	if got != want {
		t.Fatalf("parseGitSSHConfig() = %#v, want %#v", got, want)
	}
}

func TestParseGitSSHConfigDefaults(t *testing.T) {
	got, err := parseGitSSHConfig("hostname github.com\n")
	if err != nil {
		t.Fatalf("parseGitSSHConfig() error: %v", err)
	}
	want := gitSSHConfig{HostName: "github.com", Port: "22", HostKeyAlias: "github.com"}
	if got != want {
		t.Fatalf("parseGitSSHConfig() = %#v, want %#v", got, want)
	}
}

func TestGitSSHArgumentsForceSafeOptions(t *testing.T) {
	t.Setenv("VZM_GIT_SSH_IDENTITY_AGENT", "")
	intent := gitProxyIntent{Host: "github", Command: "git-upload-pack", Repo: "owner/repo.git"}
	config := gitSSHConfig{HostName: "github.com", Port: "443", HostKeyAlias: "github.com"}

	got := gitSSHArguments(intent, "140.82.112.3", config)
	want := []string{
		"-T", "-e", "none",
		"-o", "BatchMode=yes",
		"-o", "CanonicalizeHostname=no",
		"-o", "CheckHostIP=no",
		"-o", "ClearAllForwardings=yes",
		"-o", "ConnectTimeout=15",
		"-o", "ControlMaster=no",
		"-o", "ControlPath=none",
		"-o", "ControlPersist=no",
		"-o", "ForwardAgent=no",
		"-o", "ForwardX11=no",
		"-o", "ForwardX11Trusted=no",
		"-o", "GatewayPorts=no",
		"-o", "HostKeyAlias=github.com",
		"-o", "HostName=140.82.112.3",
		"-o", "KnownHostsCommand=none",
		"-o", "LocalCommand=none",
		"-o", "PermitLocalCommand=no",
		"-o", "ProxyCommand=none",
		"-o", "ProxyJump=none",
		"-o", "RemoteCommand=none",
		"-o", "RequestTTY=no",
		"-o", "ServerAliveCountMax=3",
		"-o", "ServerAliveInterval=30",
		"-o", "SessionType=default",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "Tunnel=no",
		"-o", "UpdateHostKeys=no",
		"-o", "VerifyHostkeyDNS=no",
		"-p", "443", "-l", "git",
		"github",
		"git-upload-pack 'owner/repo.git'",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("gitSSHArguments() = %#v, want %#v", got, want)
	}
}

func TestApprovalBodyForAnyMethod(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		t.Run(method, func(t *testing.T) {
			r := approvalBodyRequest(method, []byte("hello\nworld"))
			body := approvalBodyForRequest(r, inspectRequestBodyForTest(t, r))
			if body == nil || body.Text != "hello\nworld" || body.Warning != "" {
				t.Fatalf("approvalBodyForRequest() body=%#v", body)
			}
			if got := readRequestBody(t, r); got != "hello\nworld" {
				t.Fatalf("body after preview = %q", got)
			}
		})
	}
}

func TestApprovalBodyEscapesInvisibleUnicode(t *testing.T) {
	r := approvalBodyRequest(http.MethodPost, []byte("ok🙂️\ue000\U000f0000"))
	body := approvalBodyForRequest(r, inspectRequestBodyForTest(t, r))
	want := `ok\xF0\x9F\x99\x82\xEF\xB8\x8F\xEE\x80\x80\xF3\xB0\x80\x80`
	if body == nil || body.Warning == "" || body.Text != want {
		t.Fatalf("approvalBodyForRequest() body=%#v", body)
	}
}

func TestApprovalBodyEscapesInvalidUTF8(t *testing.T) {
	r := approvalBodyRequest(http.MethodPost, []byte{0xff, 'a'})
	body := approvalBodyForRequest(r, inspectRequestBodyForTest(t, r))
	if body == nil || body.Warning == "" || body.Text != `\xFFa` {
		t.Fatalf("approvalBodyForRequest() body=%#v", body)
	}
}

func approvalBodyRequest(method string, body []byte) *http.Request {
	return &http.Request{Method: method, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body))}
}

func readRequestBody(t *testing.T, r *http.Request) string {
	t.Helper()
	body, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}
