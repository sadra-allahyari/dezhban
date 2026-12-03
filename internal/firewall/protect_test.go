package firewall

import (
	"math/rand/v2"
	"net/netip"
	"reflect"
	"slices"
	"testing"
)

func pfx(t *testing.T, ss ...string) []netip.Prefix {
	t.Helper()
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			t.Fatalf("parse %q: %v", s, err)
		}
		out[i] = p
	}
	return out
}

func TestCanonPrefixes(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{"empty", nil, nil},
		{"host bits masked", []string{"203.0.113.77/24"}, []string{"203.0.113.0/24"}},
		{"contained dropped, either order", []string{"10.1.0.0/16", "10.0.0.0/8", "10.2.3.4/32"}, []string{"10.0.0.0/8"}},
		{"duplicates dropped", []string{"198.51.100.7/32", "198.51.100.7/32"}, []string{"198.51.100.7/32"}},
		{"adjacent kept separate", []string{"10.0.0.0/9", "10.128.0.0/9"}, []string{"10.0.0.0/9", "10.128.0.0/9"}},
		{"v4 sorts before v6", []string{"2001:db8::/32", "192.0.2.0/24"}, []string{"192.0.2.0/24", "2001:db8::/32"}},
		{"mapped v4 unmapped", []string{"::ffff:192.0.2.0/120"}, []string{"192.0.2.0/24"}},
		{"mapped prefix wider than v4 space dropped", []string{"::ffff:0.0.0.0/90"}, []string{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := CanonPrefixes(pfx(t, c.in...))
			var gotS []string
			for _, p := range got {
				gotS = append(gotS, p.String())
			}
			if len(gotS) == 0 && len(c.want) == 0 {
				return
			}
			if !reflect.DeepEqual(gotS, c.want) {
				t.Errorf("CanonPrefixes(%v) = %v, want %v", c.in, gotS, c.want)
			}
		})
	}
}

func TestLastAddr(t *testing.T) {
	cases := map[string]string{
		"10.0.0.0/8":       "10.255.255.255",
		"198.51.100.7/32":  "198.51.100.7",
		"0.0.0.0/0":        "255.255.255.255",
		"2001:db8::/32":    "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
		"2001:db8::1/128":  "2001:db8::1",
		"203.0.113.128/25": "203.0.113.255",
	}
	for in, want := range cases {
		if got := lastAddr(netip.MustParsePrefix(in)).String(); got != want {
			t.Errorf("lastAddr(%s) = %s, want %s", in, got, want)
		}
	}
}

func TestComplementRangesExact(t *testing.T) {
	str := func(rs []addrRange) []string {
		var out []string
		for _, r := range rs {
			out = append(out, r.String())
		}
		return out
	}
	cases := []struct {
		name string
		in   []string
		v6   bool
		want []string
	}{
		{"nothing protected v4", nil, false, []string{"0.0.0.0-255.255.255.255"}},
		{"nothing protected v6", nil, true, []string{"::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"}},
		{"one host", []string{"198.51.100.7/32"}, false,
			[]string{"0.0.0.0-198.51.100.6", "198.51.100.8-255.255.255.255"}},
		{"at the bottom", []string{"0.0.0.0/8"}, false, []string{"1.0.0.0-255.255.255.255"}},
		{"at the top", []string{"255.255.255.255/32"}, false, []string{"0.0.0.0-255.255.255.254"}},
		{"adjacent pair leaves no gap between", []string{"10.0.0.0/9", "10.128.0.0/9"}, false,
			[]string{"0.0.0.0-9.255.255.255", "11.0.0.0-255.255.255.255"}},
		{"two apart", []string{"192.0.2.0/24", "203.0.113.0/24"}, false,
			[]string{"0.0.0.0-192.0.1.255", "192.0.3.0-203.0.112.255", "203.0.114.0-255.255.255.255"}},
		{"whole space", []string{"0.0.0.0/0"}, false, nil},
		{"v6 prefix", []string{"2001:db8::/32"}, true,
			[]string{"::-2001:db7:ffff:ffff:ffff:ffff:ffff:ffff", "2001:db9::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := str(complementRanges(CanonPrefixes(pfx(t, c.in...)), c.v6))
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("complementRanges(%v) =\n  %v\nwant\n  %v", c.in, got, c.want)
			}
		})
	}
}

// TestComplementRangesMembership is the property the Windows rule rests on: an
// address is in the complement ranges exactly when no protected prefix
// contains it. Checked against brute-force containment on random lists, with
// addresses chosen near every boundary as well as at random.
func TestComplementRangesMembership(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	in := func(rs []addrRange, a netip.Addr) bool {
		for _, r := range rs {
			if r.from.Compare(a) <= 0 && a.Compare(r.to) <= 0 {
				return true
			}
		}
		return false
	}
	protected := func(ps []netip.Prefix, a netip.Addr) bool {
		for _, p := range ps {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	for range 500 {
		v6 := rng.IntN(2) == 1
		var ps []netip.Prefix
		for range 1 + rng.IntN(8) {
			var a netip.Addr
			bits := 0
			if v6 {
				var b [16]byte
				for i := range b {
					b[i] = byte(rng.IntN(256))
				}
				a, bits = netip.AddrFrom16(b), 16+rng.IntN(113)
			} else {
				a, bits = netip.AddrFrom4([4]byte{byte(rng.IntN(256)), byte(rng.IntN(256)), byte(rng.IntN(256)), byte(rng.IntN(256))}), 8+rng.IntN(25)
			}
			ps = append(ps, netip.PrefixFrom(a, bits).Masked())
		}
		canon := CanonPrefixes(ps)
		rs := complementRanges(canon, v6)
		// Ranges must be ascending and non-overlapping.
		for i := 1; i < len(rs); i++ {
			if rs[i-1].to.Compare(rs[i].from) >= 0 {
				t.Fatalf("ranges overlap or are unordered: %v", rs)
			}
		}
		var probes []netip.Addr
		for _, p := range canon {
			first, last := p.Addr(), lastAddr(p)
			probes = append(probes, first, last)
			if first.Prev().IsValid() {
				probes = append(probes, first.Prev())
			}
			if last.Next().IsValid() {
				probes = append(probes, last.Next())
			}
		}
		for _, a := range probes {
			if got, want := in(rs, a), !protected(ps, a); got != want {
				t.Fatalf("prefixes %v: %s in complement = %v, want %v", ps, a, got, want)
			}
		}
	}
}

// TestProtectConstructor pins what selective mode's posture carries, and that
// tunnel GROUPS never reach it (ADR-0017, Risks).
func TestProtectConstructor(t *testing.T) {
	in := PolicyInput{
		Tunnels:           []string{"tun0"},
		TunnelGroups:      []string{"utun"},
		Endpoints:         []netip.Addr{netip.MustParseAddr("::ffff:203.0.113.5")},
		AllowPhysicalDNS:  true,
		AllowLocalNetwork: true,
		Protected:         pfx(t, "198.51.100.7/32", "10.0.0.0/8", "10.1.0.0/16"),
	}
	want := Policy{
		Mode:            ModeProtect,
		TunnelIfaces:    []string{"tun0"},
		VPNEndpoints:    []netip.Addr{netip.MustParseAddr("203.0.113.5")},
		ProtectPrefixes: pfx(t, "10.0.0.0/8", "198.51.100.7/32"),
	}
	for name, got := range map[string]Policy{
		"Protect":      in.Protect(),
		"Guard":        in.Guard(),        // selective mode's standing posture
		"SwitchWindow": in.SwitchWindow(), // D3: a window never lifts protection
	} {
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s() =\n  %+v\nwant\n  %+v", name, got, want)
		}
	}
	// FULL BLOCK is unchanged by selective mode (D2): no protect fields, the
	// whole host cut as in guard mode.
	if fb := in.FullBlock(); fb.Mode != ModeFullBlock || fb.ProtectPrefixes != nil {
		t.Errorf("FullBlock() in selective mode = %+v, want the unchanged FULL BLOCK", fb)
	}
}

// TestNoProtectedMeansGuardUnchanged: with no protected destinations every
// constructor returns exactly what it did before selective mode existed.
func TestNoProtectedMeansGuardUnchanged(t *testing.T) {
	in := PolicyInput{Tunnels: []string{"utun4"}, Endpoints: []netip.Addr{netip.MustParseAddr("203.0.113.5")}}
	if g := in.Guard(); g.Mode != ModeGuard || g.ProtectPrefixes != nil {
		t.Errorf("Guard() = %+v, want plain ModeGuard", g)
	}
	if w := in.SwitchWindow(); w.Mode != ModeSwitchWindow || w.ProtectPrefixes != nil {
		t.Errorf("SwitchWindow() = %+v, want plain ModeSwitchWindow", w)
	}
}

func TestCheckProtectRefusesEmpty(t *testing.T) {
	if err := checkProtect(Policy{Mode: ModeProtect}); err == nil {
		t.Error("checkProtect accepted a protect policy with nothing protected")
	}
	if err := checkProtect(Policy{Mode: ModeProtect, ProtectPrefixes: pfx(t, "192.0.2.0/24")}); err != nil {
		t.Errorf("checkProtect rejected a valid policy: %v", err)
	}
	if err := checkProtect(Policy{Mode: ModeGuard}); err != nil {
		t.Errorf("checkProtect must ignore other modes: %v", err)
	}
	if !slices.Contains([]string{"protect"}, ModeProtect.String()) {
		t.Errorf("ModeProtect.String() = %q, want protect", ModeProtect.String())
	}
}

// protectGoldenPolicy is the policy every backend's protect golden renders.
func protectGoldenPolicy(t *testing.T) Policy {
	t.Helper()
	return PolicyInput{
		Tunnels:   []string{"tun0"},
		Endpoints: []netip.Addr{netip.MustParseAddr("203.0.113.5")},
		Protected: []netip.Prefix{
			netip.MustParsePrefix("198.51.100.7/32"),
			netip.MustParsePrefix("192.0.2.0/24"),
			netip.MustParsePrefix("2001:db8::/32"),
		},
	}.Protect()
}

// TestProtectCoversGeoProviders: in selective mode the geo-provider addresses
// are protected too, so an exit-country lookup can never succeed over the open
// physical link and report the user's real country (ADR-0017 / ADR-0006).
func TestProtectCoversGeoProviders(t *testing.T) {
	in := PolicyInput{
		Protected:     pfx(t, "192.0.2.0/24"),
		ProviderAddrs: []netip.Addr{netip.MustParseAddr("34.117.59.81"), netip.MustParseAddr("2606:4700::6810:1"), netip.MustParseAddr("192.0.2.9")},
	}
	got := in.Protect().ProtectPrefixes
	want := pfx(t, "34.117.59.81/32", "192.0.2.0/24", "2606:4700::6810:1/128")
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Protect().ProtectPrefixes = %v, want %v", got, want)
	}
}
