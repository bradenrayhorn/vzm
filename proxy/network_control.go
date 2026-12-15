package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"syscall"
	"time"
)

// The only shared network state is a cancellation lifetime. No host options,
// desired/sent/acknowledged revisions, or destination grants are cached here.
type networkLifetime struct {
	required bool // Tests may inject connection decisions without a live host.
	mu       sync.Mutex
	ctx      context.Context
	cancel   context.CancelFunc
}

func (s *networkLifetime) current(parent context.Context) (context.Context, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx == nil {
		if s.required {
			return nil, fmt.Errorf("host revocation connection unavailable")
		}
		return parent, nil
	}
	return s.ctx, nil
}

func (s *networkLifetime) connected(parent context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil {
		s.cancel()
	}
	s.ctx, s.cancel = context.WithCancel(parent)
}

func (s *networkLifetime) disconnect() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil {
		s.cancel()
	}
	s.ctx, s.cancel = nil, nil
}

// Closing this socket means "invalidate everything". Reconnection establishes
// a fresh lifetime, but conveys no options; each connection asks the host anew.
func (n *virtualNetwork) receiveRevocations(conn net.Conn) error {
	defer n.lifetime.disconnect()
	stop := context.AfterFunc(n.ctx, func() { conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := json.NewEncoder(conn).Encode(map[string]string{"type": "NETWORK_SUBSCRIBE"}); err != nil {
		return err
	}
	decoder := json.NewDecoder(conn)
	var message struct {
		Type string `json:"type"`
	}
	if err := decoder.Decode(&message); err != nil {
		return err
	}
	if message.Type != "NETWORK_READY" {
		return fmt.Errorf("invalid revocation handshake")
	}
	_ = conn.SetDeadline(time.Time{})
	n.lifetime.connected(n.ctx)
	// No further messages are expected. EOF, garbage, or an unexpected message
	// all revoke this lifetime and force a new handshake.
	if err := decoder.Decode(&message); err != nil {
		return err
	}
	return fmt.Errorf("unexpected revocation message")
}

func (n *virtualNetwork) watchRevocations() {
	defer n.lifetime.disconnect()
	for n.ctx.Err() == nil {
		conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(n.ctx, "unix", controlUnixPath)
		if err == nil {
			err = n.receiveRevocations(conn)
			conn.Close()
		}
		if n.ctx.Err() != nil {
			return
		}
		log.Printf("network revocation connection closed: %v", err)
		select {
		case <-n.ctx.Done():
			return
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func queryConnection(ctx context.Context, host, port string) approvalResponse {
	return askForApprovalContext(ctx, approvalRequest{Type: "NETWORK_CONNECT", Domain: host, URL: port})
}

type openNetworkContextKey struct{}

// Open requests cannot reuse an upstream socket after a private IP grant changes.
var openOutboundClient = func() *http.Client {
	transport := newOutboundTransport()
	transport.DisableKeepAlives = true
	return &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}()

// Independently reject unsafe numeric destinations even if the host grants
// them. Private/CGNAT exceptions are authorized by the host per actual dial.
func checkOpenDestination(addrPort netip.AddrPort, interfaces []netip.Prefix) error {
	addr := addrPort.Addr()
	if !addr.IsValid() || addr.Zone() != "" {
		return errBlockedDestination
	}
	addr = addr.Unmap()
	for _, prefix := range interfaces {
		if prefix.Addr().Unmap() == addr {
			return errBlockedDestination
		}
	}
	if addr.IsPrivate() || carrierGradeNATPrefix.Contains(addr) {
		return nil // Still needs host authorization before dialing.
	}
	if !isAllowedDestinationAddr(addr) {
		return errBlockedDestination
	}
	for _, prefix := range interfaces {
		if prefix.Contains(addr) {
			return errBlockedDestination
		}
	}
	return nil
}

func hostInterfacePrefixes() ([]netip.Prefix, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	prefixes := make([]netip.Prefix, 0, len(addrs))
	for _, addr := range addrs {
		prefix, err := netip.ParsePrefix(addr.String())
		if err != nil {
			return nil, err
		}
		prefixes = append(prefixes, prefix)
	}
	return prefixes, nil
}

func dialOpenTCPContext(ctx context.Context, network, address string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 15 * time.Second, ControlContext: func(ctx context.Context, network, address string, _ syscall.RawConn) error {
		if network != "tcp4" && network != "tcp6" {
			return errBlockedDestination
		}
		candidate, err := netip.ParseAddrPort(address)
		if err != nil {
			return errBlockedDestination
		}
		interfaces, err := hostInterfacePrefixes()
		if err != nil {
			return fmt.Errorf("inspect host interfaces: %w", err)
		}
		if err := checkOpenDestination(candidate, interfaces); err != nil {
			return err
		}
		// Send the actual dial target; the host authorizes its IP, not its port.
		candidate = netip.AddrPortFrom(candidate.Addr().Unmap(), candidate.Port())
		if candidate.Addr().IsPrivate() || carrierGradeNATPrefix.Contains(candidate.Addr()) {
			if !askForApprovalContext(ctx, approvalRequest{Type: "NETWORK_PRIVATE_ENDPOINT", URL: candidate.String()}).Approved {
				return errBlockedDestination
			}
		}
		return nil
	}}
	return dialer.DialContext(ctx, network, address)
}

func (n *virtualNetwork) serveOpenTCP(ctx context.Context, conn net.Conn, host, port string) error {
	upstream, err := n.dialOpenTCP(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return err
	}
	defer upstream.Close()
	stop := context.AfterFunc(ctx, func() { upstream.Close() })
	defer stop()
	return tunnelConnections(conn, conn, upstream, upstream)
}
