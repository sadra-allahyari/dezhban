package config

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Selective protection's config rules (docs/adr/0017-selective-protection.md).

// MaxProtected caps vpn.protect.destinations. It bounds the ruleset each
// backend renders; on Windows the complement of N prefixes is up to N+1
// address ranges per family on one PowerShell command line.
const MaxProtected = 1024

// Shortest prefixes accepted. Anything broader is "most of the internet",
// and two halves of the internet are the default route in disguise, which
// is guard mode, not selective protection.
const (
	minProtectBits4 = 8
	minProtectBits6 = 16
)

// normalizeProtect trims and lower-cases the mode ("" becomes "off"), trims
// destinations, rewrites every parseable one into its canonical form (host
// bits masked, a host prefix written as a bare address, IPv4-mapped IPv6
// unmapped) and drops exact duplicates of that form. Unparseable entries are
// kept verbatim, so Validate can name them.
func normalizeProtect(p *Protect) {
	p.Mode = strings.ToLower(strings.TrimSpace(p.Mode))
	if p.Mode == "" {
		p.Mode = ProtectOff
	}
	if len(p.Destinations) == 0 {
		return
	}
	seen := make(map[string]bool, len(p.Destinations))
	out := make([]string, 0, len(p.Destinations))
	for _, d := range p.Destinations {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		if pfx, err := parseProtectEntry(d); err == nil {
			d = canonProtectString(pfx)
		}
		if seen[d] {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	p.Destinations = out
}

func canonProtectString(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// parseProtectEntry parses one entry as an IP or CIDR, unmapped and masked.
// It does not apply the policy rules; ParseProtected does.
func parseProtectEntry(s string) (netip.Prefix, error) {
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap()
		if a.Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("%q: a zoned address is link-local and never goes through a tunnel", s)
		}
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		if classifyTarget(s) == kindHost {
			return netip.Prefix{}, fmt.Errorf("%q: domain names are not supported yet; list the IP addresses or CIDR ranges instead", s)
		}
		return netip.Prefix{}, fmt.Errorf("%q is not an IP address or CIDR range", s)
	}
	if a := p.Addr(); a.Is4In6() {
		if p.Bits() < 96 {
			return netip.Prefix{}, fmt.Errorf("%q: an IPv4-mapped prefix shorter than /96 is not an IPv4 range", s)
		}
		p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
	}
	return p.Masked(), nil
}

// ParseProtected validates vpn.protect.destinations and returns them as
// prefixes, in order, with empty entries skipped. Every rule here exists to
// stop a list that would either do nothing useful or break something:
//
//   - broader than /8 (IPv4) or /16 (IPv6), including 0.0.0.0/0 and ::/0:
//     protecting most of the internet is guard mode, not selective mode;
//   - loopback, link-local, multicast or unspecified: never routed through a
//     tunnel, so "protecting" them only breaks them;
//   - hostnames: not supported yet (they would need resolving through the
//     tunnel and refreshing; a separate, later decision);
//   - more than MaxProtected entries.
func ParseProtected(entries []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		p, err := parseProtectEntry(s)
		if err != nil {
			return nil, err
		}
		a := p.Addr()
		switch {
		case a.Is4() && p.Bits() < minProtectBits4, a.Is6() && p.Bits() < minProtectBits6:
			return nil, fmt.Errorf("%q is too broad (shorter than /%d): protecting most of the internet is guard mode — turn selective mode off instead",
				s, map[bool]int{true: minProtectBits4, false: minProtectBits6}[a.Is4()])
		case a.IsUnspecified():
			return nil, fmt.Errorf("%q is the unspecified address", s)
		case a.IsLoopback():
			return nil, fmt.Errorf("%q is a loopback address; it never goes through a tunnel", s)
		case a.IsLinkLocalUnicast():
			return nil, fmt.Errorf("%q is link-local; it never goes through a tunnel", s)
		case a.IsMulticast():
			return nil, fmt.Errorf("%q is multicast; it never goes through a tunnel", s)
		}
		out = append(out, p)
	}
	if len(out) > MaxProtected {
		return nil, fmt.Errorf("%d protected destinations; at most %d are allowed", len(out), MaxProtected)
	}
	return out, nil
}

var errSelectiveEmpty = errors.New("vpn.protect: selective mode needs at least one destination in vpn.protect.destinations")

// validateProtect checks the vpn.protect block. The endpoint-overlap rule is
// the lockout one: a protected prefix containing a VPN server address would
// cut the tunnel's own handshake off the physical link, so the VPN could never
// connect. Only IP-literal endpoints can be checked here; an endpoint given as
// a hostname, or learned at runtime, is still passed by the ruleset (endpoint
// passes come before the protected set), which is the runtime half of this rule.
func validateProtect(c *Config) error {
	p := c.VPN.Protect
	switch p.Mode {
	case ProtectOff, ProtectSelective, "":
	default:
		return fmt.Errorf("vpn.protect.mode: %q is not a mode; use %q or %q", p.Mode, ProtectOff, ProtectSelective)
	}
	prefixes, err := ParseProtected(p.Destinations)
	if err != nil {
		return fmt.Errorf("vpn.protect.destinations: %w", err)
	}
	if p.Selective() && len(prefixes) == 0 {
		return errSelectiveEmpty
	}
	for _, ep := range EffectiveEndpoints(c, nil) {
		a, err := netip.ParseAddr(ep)
		if err != nil {
			continue // a hostname: resolved at runtime, passed ahead of the protected set
		}
		a = a.Unmap()
		for _, pfx := range prefixes {
			if pfx.Contains(a) {
				return fmt.Errorf("vpn.protect.destinations: %s contains the VPN server address %s — "+
					"protecting it would block the VPN's own connection; remove or narrow it", canonProtectString(pfx), ep)
			}
		}
	}
	return nil
}
