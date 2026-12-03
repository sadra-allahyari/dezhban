package config

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// Selective protection's config rules (docs/adr/0017-selective-protection.md).

func protectCfg(mode string, dests ...string) Config {
	c := Default()
	c.VPN.Protect = Protect{Mode: mode, Destinations: dests}
	Normalize(&c)
	return c
}

func TestValidateProtect(t *testing.T) {
	cases := []struct {
		name      string
		mode      string
		dests     []string
		endpoints []string
		profileEP []string
		wantErr   string // substring; "" = valid
	}{
		{"off and empty: the default", "", nil, nil, nil, ""},
		{"selective with v4 and v6", "selective", []string{"203.0.113.0/24", "198.51.100.7", "2001:db8::/32"}, nil, nil, ""},
		{"off with a prepared list", "off", []string{"203.0.113.0/24"}, nil, nil, ""},
		{"selective needs a destination", "selective", nil, nil, nil, "at least one destination"},
		{"unknown mode", "everything", []string{"203.0.113.0/24"}, nil, nil, "not a mode"},
		{"IPv4 default route", "selective", []string{"0.0.0.0/0"}, nil, nil, "too broad"},
		{"IPv6 default route", "selective", []string{"::/0"}, nil, nil, "too broad"},
		{"half the internet", "selective", []string{"0.0.0.0/1"}, nil, nil, "too broad"},
		{"/8 is the broadest IPv4 accepted", "selective", []string{"11.0.0.0/8"}, nil, nil, ""},
		{"/15 IPv6 too broad", "selective", []string{"2000::/15"}, nil, nil, "too broad"},
		{"/16 is the broadest IPv6 accepted", "selective", []string{"2001::/16"}, nil, nil, ""},
		{"loopback", "selective", []string{"127.0.0.1"}, nil, nil, "loopback"},
		{"IPv6 loopback", "selective", []string{"::1"}, nil, nil, "loopback"},
		{"link-local", "selective", []string{"169.254.1.1"}, nil, nil, "link-local"},
		{"IPv6 link-local", "selective", []string{"fe80::1"}, nil, nil, "link-local"},
		{"multicast", "selective", []string{"239.1.2.3"}, nil, nil, "multicast"},
		{"unspecified", "selective", []string{"0.0.0.0"}, nil, nil, "unspecified"},
		{"domain names not yet", "selective", []string{"example.com"}, nil, nil, "domain names are not supported"},
		{"garbage", "selective", []string{"not an ip!"}, nil, nil, "not an IP address or CIDR"},
		{"private ranges are allowed", "selective", []string{"10.20.0.0/16"}, nil, nil, ""},
		{"overlaps a VPN endpoint", "selective", []string{"203.0.113.0/24"}, []string{"203.0.113.5"}, nil, "203.0.113.5"},
		{"overlaps a profile endpoint", "selective", []string{"198.51.100.0/24"}, nil, []string{"198.51.100.9"}, "198.51.100.9"},
		{"overlaps a v6 endpoint", "selective", []string{"2001:db8::/32"}, []string{"2001:db8::1"}, nil, "2001:db8::1"},
		{"hostname endpoint is not checkable, so not rejected", "selective", []string{"203.0.113.0/24"}, []string{"vpn.example.net"}, nil, ""},
		{"endpoint outside the list is fine", "selective", []string{"203.0.113.0/24"}, []string{"192.0.2.1"}, nil, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := protectCfg(c.mode, c.dests...)
			cfg.VPN.Endpoints = c.endpoints
			if c.profileEP != nil {
				cfg.VPN.Profiles = []Profile{{Name: "p", Endpoints: c.profileEP}}
			}
			err := cfg.Validate()
			switch {
			case c.wantErr == "" && err != nil:
				t.Fatalf("Validate() = %v, want valid", err)
			case c.wantErr != "" && err == nil:
				t.Fatalf("Validate() = nil, want an error containing %q", c.wantErr)
			case c.wantErr != "" && !strings.Contains(err.Error(), c.wantErr):
				t.Fatalf("Validate() = %v, want it to contain %q", err, c.wantErr)
			}
		})
	}
}

func TestValidateProtectCap(t *testing.T) {
	dests := make([]string, 0, MaxProtected+1)
	for i := range MaxProtected + 1 {
		dests = append(dests, fmt.Sprintf("10.%d.%d.0/24", i/256, i%256))
	}
	atCap, overCap := protectCfg("selective", dests[:MaxProtected]...), protectCfg("selective", dests...)
	if err := atCap.Validate(); err != nil {
		t.Fatalf("exactly MaxProtected entries rejected: %v", err)
	}
	if err := overCap.Validate(); err == nil || !strings.Contains(err.Error(), "at most") {
		t.Fatalf("MaxProtected+1 entries: err = %v, want the cap error", err)
	}
}

func TestNormalizeProtect(t *testing.T) {
	c := protectCfg(" Selective ",
		" 203.0.113.77/24 ", "203.0.113.0/24", // host bits cleared, then a duplicate
		"198.51.100.7/32", "198.51.100.7", // /32 written as a bare address, then a duplicate
		"::ffff:192.0.2.1",  // mapped → plain IPv4
		"2001:DB8::/32", "", // lower-cased by netip; empty dropped
		"example.com", // unparseable: kept verbatim so Validate can name it
	)
	want := []string{"203.0.113.0/24", "198.51.100.7", "192.0.2.1", "2001:db8::/32", "example.com"}
	if c.VPN.Protect.Mode != ProtectSelective {
		t.Errorf("mode = %q, want %q", c.VPN.Protect.Mode, ProtectSelective)
	}
	if !reflect.DeepEqual(c.VPN.Protect.Destinations, want) {
		t.Errorf("destinations = %v, want %v", c.VPN.Protect.Destinations, want)
	}
	if d := Default(); func() string { Normalize(&d); return d.VPN.Protect.Mode }() != ProtectOff {
		t.Errorf("an absent mode must normalise to %q", ProtectOff)
	}
}

// A config that never used vpn.protect must save exactly as it did before the
// key existed: no "protect" block appears.
func TestProtectOmittedWhenUnused(t *testing.T) {
	c := Default()
	Normalize(&c)
	data, err := Marshal(&c)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "protect") {
		t.Errorf("default config marshals a protect block:\n%s", data)
	}
}

// The block survives a save/load round trip, and "off" is written as absent.
func TestProtectRoundTrip(t *testing.T) {
	c := protectCfg("selective", "203.0.113.0/24", "2001:db8::/32")
	data, err := Marshal(&c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"mode": "selective"`) {
		t.Errorf("marshalled config lacks the mode:\n%s", data)
	}
	path := filepath.Join(t.TempDir(), "c.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	back, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back.VPN.Protect, c.VPN.Protect) {
		t.Errorf("round trip = %+v, want %+v", back.VPN.Protect, c.VPN.Protect)
	}
}

func TestParseProtectedPrefixes(t *testing.T) {
	ps, err := ParseProtected([]string{"203.0.113.77/24", "198.51.100.7", "", "2001:db8::1"})
	if err != nil {
		t.Fatal(err)
	}
	got := fmt.Sprint(ps)
	if want := "[203.0.113.0/24 198.51.100.7/32 2001:db8::1/128]"; got != want {
		t.Errorf("ParseProtected = %s, want %s", got, want)
	}
}
