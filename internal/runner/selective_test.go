package runner

import (
	"context"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/behnam-rk/dezhban/internal/control"
	"github.com/behnam-rk/dezhban/internal/decision"
	"github.com/behnam-rk/dezhban/internal/firewall"
	"github.com/behnam-rk/dezhban/internal/netdetect"
	"github.com/behnam-rk/dezhban/internal/state"
)

// Selective mode (docs/adr/0017-selective-protection.md): these tests pin how
// the run loop differs from the guard when Options.Protected is set.

var selProtected = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}

func upWatcherFor(name string) *netdetect.Watcher {
	return &netdetect.Watcher{
		Interval: time.Millisecond,
		Sample: func([]string) netdetect.TunnelState {
			return netdetect.TunnelState{Up: true, Name: name, Names: []string{name}}
		},
	}
}

func selectiveOpts(be Backend) Options {
	return Options{
		Monitor:   steadyMonitor{cc: "US"},
		Decider:   decision.New([]string{"IR"}, 1),
		Backend:   be,
		Log:       discardLog(),
		Interval:  time.Hour,
		Tunnels:   []string{"tun0"},
		Endpoints: []netip.Addr{netip.MustParseAddr("203.0.113.7")},
		Protected: selProtected,
		// Selective mode asks whether a tunnel is up at startup; never let the
		// answer depend on the host running the test.
		ProbeTunnelIfaces: func() ([]string, error) { return []string{"tun0"}, nil },
	}
}

func runFor(t *testing.T, d time.Duration, o Options) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	if err := Run(ctx, o); err != nil {
		t.Fatal(err)
	}
}

// D1: with no tunnel present and auto-arm on — the setup that rests a guard in
// STANDBY — selective mode installs its rules at once, and they carry the
// protected set.
func TestSelectiveArmsWithoutATunnel(t *testing.T) {
	be := &fakeBackend{}
	o := selectiveOpts(be)
	o.AutoArm = true
	o.ProbeTunnelIfaces = noTunnel
	runFor(t, 50*time.Millisecond, o)

	if len(be.calls) == 0 || be.calls[0] != "apply-protect" {
		t.Fatalf("first call = %v, want apply-protect (selective mode never rests in standby)", be.calls)
	}
	if containsCall(be.calls, "unblock") {
		t.Errorf("selective mode cleared its rules as if in standby; calls=%v", be.calls)
	}
	if got := be.policies[0].ProtectPrefixes; !slices.Equal(got, selProtected) {
		t.Errorf("startup protect policy carried %v, want %v", got, selProtected)
	}
}

// Selective mode starts with no endpoints at all: its physical link stays open
// for everything but the protected set, so the guard's "a guard with no server
// address can never redial" refusal does not apply.
func TestSelectiveStartsWithoutEndpoints(t *testing.T) {
	be := &fakeBackend{}
	o := selectiveOpts(be)
	o.Endpoints = nil
	runFor(t, 30*time.Millisecond, o)
	if !containsCall(be.calls, "apply-protect") {
		t.Fatalf("calls = %v, want the protect posture installed", be.calls)
	}
}

// A drop in selective mode cuts only the protected set, so there is nothing for
// the automatic redial window (trigger 2) to relax — it must never open.
func TestSelectiveNeverOpensTheRedialWindow(t *testing.T) {
	be := &fakeBackend{}
	o := selectiveOpts(be)
	o.Interval = time.Millisecond
	o.Watcher = flapWatcher()
	o.RedialWindow = 50 * time.Millisecond
	o.RedialBudget = testRedialBudget
	o.RedialBudgetWindow = testRedialBudgetWindow
	// A selective-mode window renders as the protect ruleset, so the backend
	// calls cannot show one opening; the published posture can.
	var mu sync.Mutex
	var postures []string
	o.Publish = func(s state.Snapshot) {
		mu.Lock()
		postures = append(postures, s.Posture)
		mu.Unlock()
	}
	runFor(t, 100*time.Millisecond, o)
	mu.Lock()
	defer mu.Unlock()
	if slices.Contains(postures, "switch-window") {
		t.Fatalf("a redial window opened in selective mode; postures = %v", postures)
	}
	if !slices.Contains(postures, "protect") {
		t.Fatalf("never published the protect posture; postures = %v", postures)
	}
}

// The hazard selective mode adds: with the physical link open, a geo lookup
// with no tunnel up SUCCEEDS and measures the user's real country. A blocked
// one must not FULL BLOCK the host — the reading is discarded, and an unknown
// holds.
func TestSelectiveIgnoresReadingsWithoutATunnel(t *testing.T) {
	be := &fakeBackend{}
	o := selectiveOpts(be)
	o.Monitor = steadyMonitor{cc: "IR"} // the real connection is in a blocked country
	o.Interval = time.Millisecond
	o.Watcher = downWatcher()
	o.ProbeTunnelIfaces = noTunnel
	runFor(t, 60*time.Millisecond, o)
	if containsCall(be.calls, "apply-fullblock") {
		t.Fatalf("selective mode FULL BLOCKed on a reading taken with no tunnel up; calls = %v", be.calls)
	}
}

// D2: with a tunnel up, a blocked exit country FULL BLOCKs the whole host
// exactly as in guard mode.
func TestSelectiveFullBlocksOnABlockedExit(t *testing.T) {
	be := &fakeBackend{}
	o := selectiveOpts(be)
	o.Monitor = steadyMonitor{cc: "IR"}
	o.Interval = time.Millisecond
	o.Watcher = upWatcherFor("tun0")
	o.ProbeTunnelIfaces = func() ([]string, error) { return []string{"tun0"}, nil }
	runFor(t, 60*time.Millisecond, o)
	if !containsCall(be.calls, "apply-fullblock") {
		t.Fatalf("a blocked exit with the tunnel up did not FULL BLOCK; calls = %v", be.calls)
	}
	for _, p := range be.policies {
		if p.Mode == firewall.ModeFullBlock && len(p.ProtectPrefixes) != 0 {
			t.Errorf("FULL BLOCK carried protect prefixes (it must be the unchanged guard FULL BLOCK): %+v", p)
		}
	}
}

// D3 over the control socket: in the protect posture, switch and pause are
// refused with the selective-mode explanation, nothing is applied, and the
// reply names the posture "protect", never "guard".
func TestSelectiveRefusesSwitchAndPause(t *testing.T) {
	be := &fakeBackend{}
	o := vpnOpts(be)
	o.Tunnels = []string{"tun0"}
	o.Protected = selProtected
	o.ProbeTunnelIfaces = func() ([]string, error) { return []string{"tun0"}, nil }
	path := startControlled(t, o)

	for _, req := range []control.Request{
		{Op: control.OpOpenSwitch, Duration: "30s"},
		{Op: control.OpPause, Duration: "30s"},
	} {
		resp := do(t, path, req)
		if resp.OK {
			t.Errorf("%s succeeded in selective mode: %+v", req.Op, resp)
		}
		if resp.Error != selectiveNothingToRelax {
			t.Errorf("%s refusal = %q, want the selective-mode explanation", req.Op, resp.Error)
		}
		if resp.Posture != "protect" {
			t.Errorf("%s reply posture = %q, want protect", req.Op, resp.Posture)
		}
	}
	if !equal(be.calls, []string{"apply-protect"}) {
		t.Fatalf("calls = %v, want only the startup protect posture", be.calls)
	}
}

// A live key must change BEHAVIOUR, not just a field (CLAUDE.md): a reload
// carrying a new protected list re-installs the standing rules with it.
func TestSelectiveReloadAppliesNewProtectedList(t *testing.T) {
	be := &fakeBackend{}
	newList := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.7/32")}
	reloadC := make(chan LiveSettings, 1)
	reloadC <- LiveSettings{Interval: time.Hour, Decider: decision.New([]string{"IR"}, 1), Protected: newList}
	o := selectiveOpts(be)
	o.ReloadC = reloadC
	runFor(t, 150*time.Millisecond, o)

	last := be.policies[len(be.policies)-1]
	if last.Mode != firewall.ModeProtect || !slices.Equal(last.ProtectPrefixes, firewall.CanonPrefixes(newList)) {
		t.Fatalf("last applied policy = %+v, want protect with %v", last, newList)
	}
}

// An empty list in a reload means "selective mode was turned off on disk",
// which needs a restart — the running daemon must keep protecting, never
// re-apply with nothing protected.
func TestSelectiveReloadIgnoresAnEmptyList(t *testing.T) {
	be := &fakeBackend{}
	reloadC := make(chan LiveSettings, 1)
	reloadC <- LiveSettings{Interval: time.Hour, Decider: decision.New([]string{"IR"}, 1)}
	o := selectiveOpts(be)
	o.ReloadC = reloadC
	runFor(t, 150*time.Millisecond, o)
	for _, p := range be.policies {
		if p.Mode != firewall.ModeProtect || len(p.ProtectPrefixes) == 0 {
			t.Fatalf("a reload with an empty list changed the posture: %+v", p)
		}
	}
}

// Guard mode is untouched: with no protected list the reported posture is
// still "guard".
func TestPostureOfGuardUnchanged(t *testing.T) {
	if got := (Options{}).postureOf(false, false, false); got != "guard" {
		t.Errorf("postureOf in guard mode = %q, want guard", got)
	}
	if got := (Options{Protected: selProtected}).postureOf(true, false, false); got != "full-block" {
		t.Errorf("postureOf(blocked) in selective mode = %q, want full-block", got)
	}
}
