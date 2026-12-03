package netdetect

import (
	"net"
	"testing"
)

// clientFixture is one interface name a VPN client is known or believed to
// create, and whether autodetect must classify it as a tunnel. The table is
// the code-side mirror of docs/usage/clients.md: update both together.
//
// basis says how the name was established, because most were NOT observed on
// a real host by whoever added them:
//
//	"documented" — stated by the client's own documentation or man page
//	"reported"   — seen in a public bug report / forum post, not by us
//	"assumed"    — inferred from how the platform names the device type
//
// A row with detect:false is a KNOWN GAP, pinned on purpose: autodetect misses
// it and the user must list the name in vpn.tunnelInterfaces. Flipping one to
// true is a behaviour change to review, not a test fix.
type clientFixture struct {
	client, os, name, basis string
	detect                  bool
}

var clientFixtures = []clientFixture{
	// WireGuard. wg-quick names the interface after the config file, so only
	// files named wg*.conf produce a recognised name.
	{"WireGuard (wg-quick)", "linux", "wg0", "documented", true},
	{"WireGuard (wg-quick)", "linux", "home", "documented", false}, // home.conf → "home": KNOWN GAP
	{"WireGuard app", "darwin", "utun5", "assumed", true},
	// WireGuard for Windows: Go reports the adapter's FRIENDLY name, which is
	// the tunnel's own name, not the "WireGuard Tunnel" driver description.
	{"WireGuard for Windows", "windows", "wg-office", "assumed", true},
	{"WireGuard for Windows", "windows", "office", "assumed", false}, // KNOWN GAP

	// OpenVPN.
	{"OpenVPN", "linux", "tun0", "documented", true},
	{"OpenVPN (dev tap)", "linux", "tap0", "documented", true},
	{"OpenVPN Connect / Tunnelblick", "darwin", "utun3", "assumed", true},
	{"OpenVPN 2.6 (wintun)", "windows", "OpenVPN Wintun", "assumed", true},
	{"OpenVPN 2.6 (TAP)", "windows", "OpenVPN TAP-Windows6", "assumed", true},
	{"OpenVPN 2.6 (DCO)", "windows", "OpenVPN Data Channel Offload", "assumed", true},

	// sing-box TUN inbound, interface_name left empty (auto-selected).
	{"sing-box", "linux", "tun0", "reported", true},
	{"sing-box", "darwin", "utun4", "reported", true},

	// v2rayN, TUN mode (runs the sing-box core with its own interface_name).
	{"v2rayN", "linux", "singbox_tun", "reported", true},
	{"v2rayN", "windows", "singbox_tun", "reported", true},
	{"v2rayN", "darwin", "utun6", "assumed", true},

	// Xray's own TUN inbound.
	{"Xray TUN", "linux", "xray0", "documented", true},

	// Hiddify (sing-box core). Only macOS is listed: utun is the only name a
	// macOS TUN can have. Linux/Windows names are unknown; see clients.md.
	{"Hiddify", "darwin", "utun7", "assumed", true},
}

func TestClientInterfaceNames(t *testing.T) {
	for _, f := range clientFixtures {
		if got := isTunnelName(f.name); got != f.detect {
			t.Errorf("%s on %s: isTunnelName(%q) = %v, want %v (basis: %s)",
				f.client, f.os, f.name, got, f.detect, f.basis)
		}
	}
}

// TestClientTunnelsStillNeedARoutableAddress: a recognised name is never
// enough on its own. The new proxy-core names go through the same
// global-unicast gate as utun, so a down or address-less device is skipped.
func TestClientTunnelsStillNeedARoutableAddress(t *testing.T) {
	routable := []net.Addr{&net.IPNet{IP: net.ParseIP("172.18.0.1"), Mask: net.CIDRMask(30, 32)}}
	linkLocal := []net.Addr{&net.IPNet{IP: net.ParseIP("fe80::1"), Mask: net.CIDRMask(64, 128)}}
	for _, name := range []string{"singbox_tun", "xray0"} {
		if !isTunnelIface(name, net.FlagUp, routable) {
			t.Errorf("isTunnelIface(%q, up, routable) = false, want true", name)
		}
		if isTunnelIface(name, net.FlagUp, linkLocal) {
			t.Errorf("isTunnelIface(%q, up, link-local only) = true, want false", name)
		}
		if isTunnelIface(name, 0, routable) {
			t.Errorf("isTunnelIface(%q, down) = true, want false", name)
		}
	}
}

// TestPhysicalUplinksAreNeverTunnels guards the direction that leaks: a
// physical uplink classified as a tunnel gets an egress accept rule and the
// kill switch silently stops covering it. Every pattern added for a client
// must leave these alone.
func TestPhysicalUplinksAreNeverTunnels(t *testing.T) {
	physical := []string{
		// Linux predictable names and common virtual bridges.
		"enp3s0", "eno1", "ens33", "wlp2s0", "wlan0", "wwan0", "usb0", "ppp0",
		"br0", "virbr0", "docker0", "veth1a2b3c",
		// macOS.
		"en0", "en1", "bridge0", "awdl0", "llw0", "anpi0",
		// Windows friendly names.
		"Ethernet", "Ethernet 2", "Wi-Fi", "Wi-Fi 2", "Cellular",
		"Local Area Connection", "vEthernet (WSL)", "vEthernet (Default Switch)",
		"Bluetooth Network Connection",
	}
	for _, n := range physical {
		if isTunnelName(n) {
			t.Errorf("isTunnelName(%q) = true: a physical uplink would be left open", n)
		}
	}
}
