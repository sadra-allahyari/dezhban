//go:build linux && netns

// Real-kernel test of selective protection (docs/adr/0017), run against the
// actual nftables backend inside a throwaway, unprivileged network namespace.
// Nothing here touches the host's firewall: the test re-executes itself under
// `unshare -rn` (a new user + network namespace) and only the child installs
// rules, into a namespace that disappears when it exits.
//
//	go test -tags netns -run TestNetnsSelective -v ./internal/runner
//
// Needs `unshare`, `ip` and `nft` on PATH and unprivileged user namespaces
// enabled; skips otherwise. Build-tagged so CI and `go test ./...` never run it
// by accident. Listed in docs/contribute/testing.md.

package runner

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/behnam-rk/dezhban/internal/decision"
	"github.com/behnam-rk/dezhban/internal/firewall"
)

const netnsChildEnv = "DEZHBAN_NETNS_CHILD"

func TestNetnsSelective(t *testing.T) {
	if os.Getenv(netnsChildEnv) == "" {
		for _, bin := range []string{"unshare", "ip", "nft"} {
			if _, err := exec.LookPath(bin); err != nil {
				t.Skipf("%s not found: %v", bin, err)
			}
		}
		cmd := exec.Command("unshare", "-rn", os.Args[0], "-test.run=^TestNetnsSelective$", "-test.v")
		cmd.Env = append(os.Environ(), netnsChildEnv+"=1")
		out, err := cmd.CombinedOutput()
		t.Logf("namespace child output:\n%s", out)
		if err != nil {
			if strings.Contains(string(out), "Operation not permitted") && !strings.Contains(string(out), "--- FAIL") {
				t.Skipf("unprivileged user namespaces unavailable: %v", err)
			}
			t.Fatalf("namespace child failed: %v", err)
		}
		return
	}
	netnsChild(t)
}

func sh(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("%v: %v\n%s", args, err, out)
	}
}

// send reports whether a UDP datagram to dst got past the output hook. An nft
// drop in output surfaces as EPERM from sendto; anything else (including
// "sent") means the firewall let it through.
func send(t *testing.T, dst netip.Addr, dev string) bool {
	t.Helper()
	bits := 32
	if dst.Is6() {
		bits = 128
	}
	sh(t, "ip", "route", "replace", fmt.Sprintf("%s/%d", dst, bits), "dev", dev)
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(dst, 9)))
	if err != nil {
		t.Fatalf("dial %s: %v", dst, err)
	}
	defer conn.Close()
	_, err = conn.Write([]byte("x"))
	return !errors.Is(err, syscall.EPERM)
}

func netnsChild(t *testing.T) {
	sh(t, "ip", "link", "set", "lo", "up")
	sh(t, "ip", "link", "add", "eth0", "type", "dummy")
	sh(t, "ip", "link", "set", "eth0", "up")
	sh(t, "ip", "addr", "add", "10.9.0.2/24", "dev", "eth0")
	sh(t, "ip", "-6", "addr", "add", "fd00:9::2/64", "dev", "eth0", "nodad")
	sh(t, "ip", "link", "add", "tun0", "type", "dummy")
	sh(t, "ip", "link", "set", "tun0", "up")
	sh(t, "ip", "addr", "add", "172.18.0.2/30", "dev", "tun0")
	sh(t, "ip", "-6", "addr", "add", "fd00:18::2/64", "dev", "tun0", "nodad")
	sh(t, "ip", "route", "add", "default", "dev", "eth0")
	sh(t, "ip", "-6", "route", "add", "default", "dev", "eth0")

	be, err := firewall.New()
	if err != nil {
		t.Fatal(err)
	}
	var panicked atomic.Bool
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	o := Options{
		Monitor:           steadyFailMonitor{}, // no network in here; an unknown holds
		Decider:           decision.New([]string{"IR"}, 1),
		Backend:           be,
		Log:               discardLog(),
		Interval:          time.Hour,
		Tunnels:           []string{"tun0"},
		Endpoints:         []netip.Addr{netip.MustParseAddr("203.0.113.5")},
		Protected:         []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/32")},
		ProbeTunnelIfaces: func() ([]string, error) { return []string{"tun0"}, nil },
		VerifyInterval:    200 * time.Millisecond,
		PanicDisarmed:     panicked.Load,
	}
	go func() { done <- Run(ctx, o) }()
	defer func() {
		cancel()
		<-done
	}()

	var (
		protected4 = netip.MustParseAddr("192.0.2.10")
		protected6 = netip.MustParseAddr("2001:db8::1")
		open4      = netip.MustParseAddr("198.51.100.20")
		open6      = netip.MustParseAddr("2606:4700::1")
		endpoint   = netip.MustParseAddr("203.0.113.5")
	)
	type probe struct {
		dst  netip.Addr
		dev  string
		pass bool
	}
	enforcing := []probe{
		{protected4, "eth0", false}, // protected, off-tunnel: cut
		{protected6, "eth0", false},
		{protected4, "tun0", true}, // protected, through the tunnel: passes
		{protected6, "tun0", true},
		{open4, "eth0", true}, // unprotected: untouched
		{open6, "eth0", true},
		{endpoint, "eth0", true}, // the VPN's own server: always reachable
	}
	check := func(stage string, want []probe) {
		t.Helper()
		for _, p := range want {
			if got := send(t, p.dst, p.dev); got != p.pass {
				t.Errorf("%s: %s via %s passed=%v, want %v", stage, p.dst, p.dev, got, p.pass)
			}
		}
	}
	waitFor := func(what string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for !cond() {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s", what)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}

	waitFor("rules installed", func() bool { ok, _ := be.IsBlocked(); return ok })
	check("armed", enforcing)

	// Someone flushes every nft rule by hand: verification must notice within
	// VerifyInterval and put the protect posture back.
	sh(t, "nft", "flush", "ruleset")
	if send(t, protected4, "eth0") != true {
		t.Fatal("after `nft flush ruleset` the protected address should be reachable until repair")
	}
	waitFor("verification repair", func() bool { return !send(t, protected4, "eth0") })
	check("repaired", enforcing)

	// `dezhban panic`: set the disarm marker, then Cleanup. Everything opens,
	// and verification must NOT reinstate the rules behind the operator.
	panicked.Store(true)
	if err := be.Cleanup(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * o.VerifyInterval)
	open := []probe{{protected4, "eth0", true}, {protected6, "eth0", true}, {open4, "eth0", true}}
	check("after panic", open)
}
