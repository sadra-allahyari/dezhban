package main

import (
	"fmt"
	"net/netip"
	"os"
	"strings"

	"github.com/behnam-rk/dezhban/internal/config"
	"github.com/behnam-rk/dezhban/internal/render"
	"github.com/behnam-rk/dezhban/internal/state"
)

// dezhban protect: manage selective protection's list
// (docs/adr/0017-selective-protection.md). add and remove are thin wrappers
// over `config set vpn.protect.destinations`, so they share its validation,
// its write elevation, and its live reload with its "Saved and applied"
// report. list reads only.

const protectUsage = `usage: dezhban protect <subcommand>

  list                     Show the protected destinations and whether selective mode is on (no root)
  add <ip|cidr>...         Protect destinations: they may leave only through the VPN
  remove <ip|cidr>...      Stop protecting destinations

Selective mode guards ONLY these destinations; other traffic is NOT guarded.
It is off until you turn it on:

  sudo dezhban config set vpn.protect.mode selective   (restart required)

add/remove apply live to a running dezhban. See docs/usage/config.md
("Selective protection") and docs/concepts/modes.md.`

func cmdProtect(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, protectUsage)
		return 2
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "list":
		return cmdProtectList(rest)
	case "add":
		return cmdProtectEdit("protect add", rest, true)
	case "remove":
		return cmdProtectEdit("protect remove", rest, false)
	case "help", "-h", "--help":
		fmt.Println(protectUsage)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown protect subcommand %q\n\n%s\n", sub, protectUsage)
		return 2
	}
}

func cmdProtectList(args []string) int {
	cfgPath, rest := stripConfigFlag(args)
	if len(rest) > 0 {
		fmt.Fprintln(os.Stderr, "protect list: takes no arguments")
		return 2
	}
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "protect list:", err)
		return 1
	}
	p := cfg.VPN.Protect
	if p.Selective() {
		fmt.Println("selective mode: ON — only these destinations are guarded; other traffic is NOT")
	} else {
		fmt.Println("selective mode: off — the guard protects all traffic; this list is not in use")
	}
	if len(p.Destinations) == 0 {
		fmt.Println("no protected destinations")
	}
	for _, d := range p.Destinations {
		fmt.Println("  " + d)
	}
	// What the running daemon is actually doing, when it is running. Silent
	// otherwise: the list above is the config, not the enforcement.
	if snap, err := state.Read(defaultStatePath()); err == nil && snap.Posture != render.PostureStopped {
		fmt.Printf("\nnow: %s\n", render.Text(snap).Headline)
	}
	if !p.Selective() && len(p.Destinations) > 0 {
		fmt.Println("\nturn it on with: sudo dezhban config set vpn.protect.mode selective   (restart required)")
	}
	return 0
}

// cmdProtectEdit adds or removes entries, then writes the whole list through
// configSet. Entries are checked here first so a typo gets a message about the
// entry, not about the list.
func cmdProtectEdit(name string, args []string, add bool) int {
	cfgPath, entries := stripConfigFlag(args)
	if len(entries) == 0 {
		fmt.Fprintf(os.Stderr, "%s: at least one IP address or CIDR range is required\n", name)
		return 2
	}
	parsed, err := config.ParseProtected(entries)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
		return 1
	}
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
		return 1
	}
	next, changed, err := editProtected(cfg.VPN.Protect.Destinations, parsed, add)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
		return 1
	}
	if !changed {
		fmt.Printf("%s: nothing to change\n", name)
		return 0
	}
	if !add && len(next) == 0 && cfg.VPN.Protect.Selective() {
		fmt.Fprintf(os.Stderr, "%s: that would leave selective mode with nothing to protect; "+
			"turn it off first: sudo dezhban config set vpn.protect.mode off\n", name)
		return 1
	}
	return configSet(cfgPath, []string{"vpn.protect.destinations=" + strings.Join(next, ",")}, false)
}

// editProtected returns current with entries added or removed, comparing by
// canonical prefix so "198.51.100.7" and "198.51.100.7/32" are the same entry.
// Removing an entry that is not in the list is an error, not a silent no-op:
// the user believes something is protected that is not, or the reverse.
func editProtected(current []string, entries []netip.Prefix, add bool) (next []string, changed bool, err error) {
	key := func(s string) string {
		if ps, err := config.ParseProtected([]string{s}); err == nil && len(ps) == 1 {
			return ps[0].String()
		}
		return s
	}
	have := make(map[string]bool, len(current))
	for _, c := range current {
		have[key(c)] = true
	}
	if add {
		next = append([]string(nil), current...)
		for _, e := range entries {
			if !have[e.String()] {
				have[e.String()] = true
				next = append(next, canonEntry(e))
				changed = true
			}
		}
		return next, changed, nil
	}
	drop := make(map[string]bool, len(entries))
	for _, e := range entries {
		if !have[e.String()] {
			return nil, false, fmt.Errorf("%s is not in the protected list (see: dezhban protect list)", canonEntry(e))
		}
		drop[e.String()] = true
	}
	for _, c := range current {
		if drop[key(c)] {
			changed = true
			continue
		}
		next = append(next, c)
	}
	return next, changed, nil
}

func canonEntry(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}
