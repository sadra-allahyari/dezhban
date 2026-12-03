package firewall

import (
	"errors"
	"net/netip"
	"slices"
)

// Selective protection (docs/adr/0017-selective-protection.md).
//
// Every backend renders ModeProtect with the same shape as the guard: a default
// deny, then passes for loopback, the concrete tunnel interfaces, the VPN
// endpoints, and finally EVERY DESTINATION NOT IN THE PROTECTED SET. Protected
// destinations therefore leave only through a tunnel, and everything else is
// untouched. The complement form, rather than "default accept + drop the
// protected set off-tunnel", exists because Windows Firewall cannot express the
// latter (Block always beats Allow), and because it keeps a newly appeared
// interface fail-closed for protected traffic.

// CanonPrefixes returns ps normalised for rendering: IPv4-mapped IPv6 unmapped,
// host bits masked off, invalid entries dropped, sorted (IPv4 first), and every
// prefix contained in another one removed. Deterministic, so rendered rulesets
// are byte-stable; overlap-free, so the Windows complement is well defined.
//
// Unmapping matters for the same reason as canonAddrs: a mapped prefix would
// render as an inet6 rule that real IPv4 traffic never matches.
func CanonPrefixes(ps []netip.Prefix) []netip.Prefix {
	if len(ps) == 0 {
		return nil
	}
	out := make([]netip.Prefix, 0, len(ps))
	for _, p := range ps {
		if !p.IsValid() {
			continue
		}
		addr, bits := p.Addr(), p.Bits()
		if addr.Is4In6() {
			if bits < 96 {
				continue // a mapped prefix shorter than /96 spans non-IPv4 space
			}
			addr, bits = addr.Unmap(), bits-96
		}
		out = append(out, netip.PrefixFrom(addr, bits).Masked())
	}
	slices.SortFunc(out, comparePrefix)
	// Sorted by address then by length (shorter first), a prefix contained in
	// an earlier kept one always comes after it, so one pass suffices.
	kept := out[:0]
	for _, p := range out {
		if n := len(kept); n > 0 && kept[n-1].Overlaps(p) && kept[n-1].Bits() <= p.Bits() {
			continue
		}
		kept = append(kept, p)
	}
	return kept
}

func comparePrefix(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return a.Bits() - b.Bits()
}

// splitPrefixFamilies splits canonical prefixes into IPv4 and IPv6, keeping order.
func splitPrefixFamilies(ps []netip.Prefix) (v4, v6 []netip.Prefix) {
	for _, p := range ps {
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	return v4, v6
}

// addrRange is an inclusive address range.
type addrRange struct{ from, to netip.Addr }

// lastAddr returns the highest address inside p.
func lastAddr(p netip.Prefix) netip.Addr {
	p = p.Masked()
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// complementRanges returns the address ranges of one family NOT covered by ps,
// in ascending order. ps must be canonical (CanonPrefixes) and of that family
// only. With no prefixes it returns the whole family as one range; when the
// prefixes cover the whole family it returns nil (validation forbids that).
func complementRanges(ps []netip.Prefix, v6 bool) []addrRange {
	lo, hi := netip.IPv4Unspecified(), netip.AddrFrom4([4]byte{255, 255, 255, 255})
	if v6 {
		lo, hi = netip.IPv6Unspecified(), netip.AddrFrom16([16]byte{
			0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
			0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		})
	}
	var out []addrRange
	next := lo // lowest address not yet accounted for
	done := false
	for _, p := range ps {
		first, last := p.Addr(), lastAddr(p)
		if first.Compare(next) > 0 {
			out = append(out, addrRange{next, first.Prev()})
		}
		if last == hi {
			done = true
			break
		}
		if n := last.Next(); n.Compare(next) > 0 {
			next = n
		}
	}
	if !done {
		out = append(out, addrRange{next, hi})
	}
	return out
}

// String renders r as Windows Firewall accepts it: "a" for a single address,
// "a-b" for a range.
func (r addrRange) String() string {
	if r.from == r.to {
		return r.from.String()
	}
	return r.from.String() + "-" + r.to.String()
}

// prefixString renders a host-length prefix as a bare address and anything
// shorter in CIDR form, so "198.51.100.7" stays readable in every ruleset.
func prefixString(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// checkProtect is the seam check every backend's Apply runs: a ModeProtect
// policy with no protected destination is refused, because its complement pass
// would let everything out while the posture claims to protect something.
func checkProtect(p Policy) error {
	if p.Mode == ModeProtect && len(p.ProtectPrefixes) == 0 {
		return errEmptyProtect
	}
	return nil
}

var errEmptyProtect = errors.New("protect mode requires at least one protected destination")
