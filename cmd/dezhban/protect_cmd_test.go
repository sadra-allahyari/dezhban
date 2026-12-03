package main

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/behnam-rk/dezhban/internal/config"
)

func protectTestConfig(t *testing.T, mode string, dests ...string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.json")
	c := config.Default()
	c.VPN.Endpoints = []string{"203.0.113.5"}
	c.VPN.Protect = config.Protect{Mode: mode, Destinations: dests}
	if err := config.Save(p, &c); err != nil {
		t.Fatal(err)
	}
	return p
}

func protectedOn(t *testing.T, path string) []string {
	t.Helper()
	c, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return c.VPN.Protect.Destinations
}

func TestProtectAddRemoveRoundTrip(t *testing.T) {
	p := protectTestConfig(t, "selective", "192.0.2.0/24")

	if code := cmdProtect([]string{"add", "198.51.100.7/32", "2001:db8::/32", "--config", p}); code != 0 {
		t.Fatalf("protect add exited %d", code)
	}
	if got, want := protectedOn(t, p), []string{"192.0.2.0/24", "198.51.100.7", "2001:db8::/32"}; !slices.Equal(got, want) {
		t.Fatalf("after add: %v, want %v", got, want)
	}
	// The same destination in another spelling is the same entry.
	if code := cmdProtect([]string{"add", "198.51.100.7", "--config", p}); code != 0 {
		t.Fatalf("re-adding an existing entry exited %d, want 0 (nothing to change)", code)
	}
	if code := cmdProtect([]string{"remove", "198.51.100.7/32", "--config", p}); code != 0 {
		t.Fatalf("protect remove exited %d", code)
	}
	if got, want := protectedOn(t, p), []string{"192.0.2.0/24", "2001:db8::/32"}; !slices.Equal(got, want) {
		t.Fatalf("after remove: %v, want %v", got, want)
	}
	if code := cmdProtect([]string{"list", "--config", p}); code != 0 {
		t.Fatalf("protect list exited %d", code)
	}
}

// Every refusal leaves the file untouched.
func TestProtectRefusals(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{"default route", []string{"add", "0.0.0.0/0"}},
		{"domain", []string{"add", "example.com"}},
		{"overlaps the VPN endpoint", []string{"add", "203.0.113.0/24"}},
		{"remove what is not there", []string{"remove", "198.51.100.9"}},
		{"remove the last entry while selective", []string{"remove", "192.0.2.0/24"}},
		{"no entries", []string{"add"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := protectTestConfig(t, "selective", "192.0.2.0/24")
			if code := cmdProtect(append(c.args, "--config", p)); code == 0 {
				t.Fatalf("protect %v exited 0, want a refusal", c.args)
			}
			if got := protectedOn(t, p); !slices.Equal(got, []string{"192.0.2.0/24"}) {
				t.Fatalf("a refused edit changed the list to %v", got)
			}
		})
	}
}

// With selective mode off, the list can be prepared — and emptied.
func TestProtectEditWhileOff(t *testing.T) {
	p := protectTestConfig(t, "off")
	if code := cmdProtect([]string{"add", "192.0.2.0/24", "--config", p}); code != 0 {
		t.Fatalf("add while off exited %d", code)
	}
	if code := cmdProtect([]string{"remove", "192.0.2.0/24", "--config", p}); code != 0 {
		t.Fatalf("removing the last entry while off exited %d", code)
	}
	if got := protectedOn(t, p); len(got) != 0 {
		t.Fatalf("list = %v, want empty", got)
	}
}

// print-rules renders the same posture the daemon installs.
func TestPrintRulesProtectMode(t *testing.T) {
	p := protectTestConfig(t, "selective", "192.0.2.0/24")
	cfg, err := config.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policyForMode(cfg, newLogger(cfg), "protect")
	if err != nil {
		t.Fatal(err)
	}
	if pol.Mode.String() != "protect" || len(pol.ProtectPrefixes) != 1 {
		t.Fatalf("print-rules --mode protect = %+v", pol)
	}
	// In selective mode the daemon's standing posture IS the protect posture,
	// so --mode guard must preview that, not a guard it would never install.
	if g, _ := policyForMode(cfg, newLogger(cfg), "guard"); g.Mode.String() != "protect" {
		t.Fatalf("print-rules --mode guard in selective mode = %s, want protect", g.Mode)
	}
	off := protectTestConfig(t, "off", "192.0.2.0/24")
	cfgOff, _ := config.Load(off)
	if _, err := policyForMode(cfgOff, newLogger(cfgOff), "protect"); err == nil {
		t.Fatal("print-rules --mode protect with selective mode off must refuse")
	}
}
