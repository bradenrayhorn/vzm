package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestOpenDestinationSafety(t *testing.T) {
	interfaces := []netip.Prefix{
		netip.MustParsePrefix("10.1.2.3/24"), netip.MustParsePrefix("8.8.4.4/24"),
		netip.MustParsePrefix("2606:4700::1234/64"), netip.MustParsePrefix("fd00::1/64"),
	}
	// Private/CGNAT eligibility is not authorization: those candidates still
	// require an exact host grant before dialing.
	for _, endpoint := range []string{
		"1.1.1.1:443", "[2606:4700:4700::1111]:443",
		"10.1.2.4:5432", "[::ffff:10.1.2.4]:5432", "[fd00::2]:5432", "100.64.1.2:5432",
	} {
		if err := checkOpenDestination(netip.MustParseAddrPort(endpoint), interfaces); err != nil {
			t.Errorf("%s: %v", endpoint, err)
		}
	}
	for _, endpoint := range []string{
		"8.8.4.4:443", "8.8.4.5:443", "[2606:4700::1234]:443", "[2606:4700::5678]:443",
		"10.1.2.3:5432", "[::ffff:10.1.2.3]:5432", "[fd00::1]:5432",
		"127.0.0.1:443", "[::1]:443", "[::ffff:127.0.0.1]:443", "169.254.169.254:80",
		"[fe80::1]:443", "[fd00::2%en0]:443", "0.0.0.0:443", "224.0.0.1:443",
		"198.18.0.1:443", "192.0.2.1:443", "[64:ff9b::a00:1]:443", "[2002:a00:1::1]:443",
	} {
		if err := checkOpenDestination(netip.MustParseAddrPort(endpoint), interfaces); !errors.Is(err, errBlockedDestination) {
			t.Errorf("%s: %v", endpoint, err)
		}
	}
}

func TestRevocationHandshakeAndFailClosed(t *testing.T) {
	n := &virtualNetwork{ctx: context.Background(), lifetime: networkLifetime{required: true}}
	if _, err := n.lifetime.current(n.ctx); err == nil {
		t.Fatal("network allowed before subscription")
	}
	for _, ending := range []string{"disconnect", "invalid-json", "unexpected-message"} {
		proxy, host := net.Pipe()
		_ = host.SetDeadline(time.Now().Add(3 * time.Second))
		done := make(chan error, 1)
		go func() { defer proxy.Close(); done <- n.receiveRevocations(proxy) }()
		decoder, encoder := json.NewDecoder(host), json.NewEncoder(host)
		var message map[string]string
		if err := decoder.Decode(&message); err != nil || message["type"] != "NETWORK_SUBSCRIBE" {
			t.Fatal("missing subscription", err)
		}
		if _, err := n.lifetime.current(n.ctx); err == nil {
			t.Fatal("enabled before ready")
		}
		if err := encoder.Encode(map[string]string{"type": "NETWORK_READY"}); err != nil {
			t.Fatal(err)
		}
		var active context.Context
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			active, _ = n.lifetime.current(n.ctx)
			if active != nil {
				break
			}
			time.Sleep(time.Millisecond)
		}
		if active == nil {
			t.Fatal("no active lifetime")
		}
		switch ending {
		case "invalid-json":
			_, _ = io.WriteString(host, "invalid\n")
		case "unexpected-message":
			_ = encoder.Encode(map[string]string{"type": "UNEXPECTED"})
		}
		host.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("subscription did not stop")
		}
		if active.Err() == nil {
			t.Fatal("disconnect did not revoke streams")
		}
		if _, err := n.lifetime.current(n.ctx); err == nil {
			t.Fatal("disconnect allowed new traffic")
		}
	}
}

func TestRevocationReconnect(t *testing.T) {
	dir, err := os.MkdirTemp("", "vzm-r-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "r")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	old := controlUnixPath
	controlUnixPath = path
	defer func() { controlUnixPath = old }()
	ctx, cancel := context.WithCancel(context.Background())
	n := &virtualNetwork{ctx: ctx, lifetime: networkLifetime{required: true}}
	done := make(chan struct{})
	go func() { n.watchRevocations(); close(done) }()
	defer func() { cancel(); <-done }()
	var previous context.Context
	for i := 0; i < 2; i++ {
		_ = listener.SetDeadline(time.Now().Add(3 * time.Second))
		conn, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		var message map[string]string
		if err := json.NewDecoder(conn).Decode(&message); err != nil || message["type"] != "NETWORK_SUBSCRIBE" {
			t.Fatal("missing subscription", err)
		}
		if previous != nil && previous.Err() == nil {
			t.Fatal("old lifetime survived reconnect")
		}
		if _, err := n.lifetime.current(ctx); err == nil {
			t.Fatal("enabled before ready")
		}
		if err := json.NewEncoder(conn).Encode(map[string]string{"type": "NETWORK_READY"}); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			previous, _ = n.lifetime.current(ctx)
			if previous != nil {
				break
			}
			time.Sleep(time.Millisecond)
		}
		if previous == nil {
			t.Fatal("no fresh lifetime")
		}
		conn.Close()
	}
}

func TestOpenDialChecksActualNumericCandidateWithHost(t *testing.T) {
	var queries atomic.Int32
	testApprovals(t, func(r approvalRequest) approvalResponse {
		queries.Add(1)
		if r.Type != "NETWORK_PRIVATE_ENDPOINT" || r.URL != "10.250.251.252:5432" {
			t.Errorf("unexpected query %+v", r)
		}
		return approvalResponse{Approved: false}
	})
	conn, err := dialOpenTCPContext(context.Background(), "tcp", "10.250.251.252:5432")
	if conn != nil {
		conn.Close()
		t.Fatal("dialed denied destination")
	}
	if !errors.Is(err, errBlockedDestination) || queries.Load() != 1 {
		t.Fatalf("queries=%d err=%v", queries.Load(), err)
	}
	for _, target := range []string{"localhost:5432", "127.0.0.1:5432", "[::ffff:127.0.0.1]:5432"} {
		conn, err := dialOpenTCPContext(context.Background(), "tcp", target)
		if conn != nil {
			conn.Close()
			t.Fatal("dialed unsafe destination")
		}
		if !errors.Is(err, errBlockedDestination) {
			t.Fatalf("%s: %v", target, err)
		}
	}
	if queries.Load() != 1 {
		t.Fatal("unsafe destination reached host authorization")
	}
}

func TestOpenPrivateEndpointChecksNormalizeMappedIPv4(t *testing.T) {
	var queries atomic.Int32
	testApprovals(t, func(r approvalRequest) approvalResponse {
		queries.Add(1)
		if r.Type != "NETWORK_PRIVATE_ENDPOINT" || r.URL != "10.250.251.252:5432" {
			t.Errorf("non-canonical endpoint query: %+v", r)
		}
		return approvalResponse{Approved: false}
	})
	conn, err := dialOpenTCPContext(context.Background(), "tcp", "[::ffff:10.250.251.252]:5432")
	if conn != nil {
		conn.Close()
		t.Fatal("dialed denied endpoint")
	}
	if !errors.Is(err, errBlockedDestination) || queries.Load() != 1 {
		t.Fatalf("queries=%d err=%v", queries.Load(), err)
	}
}

func TestConnectionSetupQueriesHost(t *testing.T) {
	var queries atomic.Int32
	testApprovals(t, func(r approvalRequest) approvalResponse {
		queries.Add(1)
		if r.Type != "NETWORK_CONNECT" || r.Domain != "example.test" || r.URL != "443" {
			t.Errorf("bad query %+v", r)
		}
		return approvalResponse{Approved: true, Open: true, Intercept: false}
	})
	decision := queryConnection(context.Background(), "example.test", "443")
	if !decision.Approved || !decision.Open || decision.Intercept || queries.Load() != 1 {
		t.Fatalf("decision=%+v", decision)
	}
}

func TestRevocationCancelsPendingSetup(t *testing.T) {
	pending := make(chan struct{})
	guest := newTestGuest(t, func(n *virtualNetwork) {
		n.lifetime.connected(n.ctx)
		n.queryConnection = func(ctx context.Context, _, _ string) approvalResponse {
			close(pending)
			<-ctx.Done()
			return approvalResponse{Approved: true, Open: true}
		}
		n.dialOpenTCP = func(context.Context, string, string) (net.Conn, error) {
			t.Error("stale setup dialed upstream")
			return nil, errors.New("unexpected dial")
		}
	})
	done := make(chan struct{})
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		conn, err := guest.dial(ctx, "1.1.1.1", 443)
		if err == nil {
			conn.Close()
		}
		close(done)
	}()
	select {
	case <-pending:
	case <-time.After(3 * time.Second):
		t.Fatal("setup did not query")
	}
	guest.host.lifetime.disconnect()
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		t.Fatal("setup did not cancel")
	}
}

func TestOpenSelectedDomainStillApprovesAndReplacesSecrets(t *testing.T) {
	var connects, requests atomic.Int32
	testApprovals(t, func(r approvalRequest) approvalResponse {
		if r.Domain != "example.test" {
			t.Errorf("unexpected domain %s", r.Domain)
		}
		switch r.Type {
		case "CONNECT":
			connects.Add(1)
		case "REQUEST":
			requests.Add(1)
			if len(r.Secrets) != 1 || r.Secrets[0].Name != "token" {
				t.Errorf("missing secret inspection: %+v", r)
			}
		default:
			t.Errorf("unexpected approval type %s", r.Type)
		}
		return approvalResponse{Approved: true, Substitutions: map[string]string{"token": "host-secret"}}
	})
	old := openOutboundClient
	openOutboundClient = &http.Client{Transport: testRoundTripper(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Authorization") != "Bearer host-secret" {
			t.Error("secret was not substituted")
		}
		if open, _ := r.Context().Value(openNetworkContextKey{}).(bool); !open {
			t.Error("Open destination checks lost from request context")
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})}
	t.Cleanup(func() { openOutboundClient = old })
	guest := newTestGuest(t, func(n *virtualNetwork) {
		n.queryConnection = func(ctx context.Context, host, port string) approvalResponse {
			return approvalResponse{Approved: true, Open: true, Intercept: host == "example.test" && port == "443"}
		}
	})
	client := guest.client(t)
	req, err := http.NewRequest("GET", "https://example.test/path", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer {vzm:token}")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || string(body) != "ok" {
		t.Fatalf("body=%q err=%v", body, err)
	}
	if connects.Load() != 1 || requests.Load() != 1 {
		t.Fatalf("CONNECT=%d REQUEST=%d", connects.Load(), requests.Load())
	}
}

func TestOpenOpaqueTCPAndRevocation(t *testing.T) {
	var approvals atomic.Int32
	testApprovals(t, func(r approvalRequest) approvalResponse {
		approvals.Add(1)
		return approvalResponse{Approved: false}
	})
	connected := make(chan net.Conn, 2)
	guest := newTestGuest(t, func(n *virtualNetwork) {
		n.lifetime.connected(n.ctx)
		n.queryConnection = func(context.Context, string, string) approvalResponse {
			return approvalResponse{Approved: true, Open: true}
		}
		n.dialOpenTCP = func(ctx context.Context, network, address string) (net.Conn, error) {
			if open, _ := ctx.Value(openNetworkContextKey{}).(bool); !open {
				t.Error("missing Open dial policy")
			}
			a, b := net.Pipe()
			connected <- b
			return a, nil
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, port := range []uint16{443, 5432} {
		conn, err := guest.dial(ctx, "1.1.1.1", port)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		var upstream net.Conn
		select {
		case upstream = <-connected:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		defer upstream.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		_ = upstream.SetDeadline(time.Now().Add(3 * time.Second))
		go func() { _, _ = io.WriteString(upstream, "opaque\x00\xff") }()
		data := make([]byte, 8)
		if _, err := io.ReadFull(conn, data); err != nil || string(data) != "opaque\x00\xff" {
			t.Fatalf("opaque payload %q: %v", data, err)
		}
		if port == 5432 {
			guest.host.lifetime.disconnect()
			if _, err := upstream.Read(make([]byte, 1)); err == nil {
				t.Fatal("grant change did not close upstream")
			}
			if _, err := conn.Read(make([]byte, 1)); err == nil {
				t.Fatal("grant change did not close guest")
			}
		}
	}
	if approvals.Load() != 0 {
		t.Fatalf("Open passthrough prompted %d times", approvals.Load())
	}
}
