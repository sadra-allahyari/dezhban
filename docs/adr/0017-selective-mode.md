# ADR-0017: Selective mode — a second, explicitly chosen enforcement mode for guarded destinations

**Date**: 2026-12-03
**Status**: accepted, implemented (2026-12-03)
**Deciders**: Sadra Allahyari (fork owner)
**Amends**: [ADR-0001](0001-single-guard-mode.md) (narrowly — see "Relationship to ADR-0001")

## Context

dezhban has one enforcement model: the guard. Every byte that leaves the machine must
go through the tunnel, so a VPN drop cuts the whole host. That is the right product
for people who can live entirely behind the VPN, and many of this fork's users cannot.
Domestic banking, government, payment and delivery services often refuse foreign
addresses. The VPN is slow, metered, or both. And a whole-host cut on every drop is
something people switch off rather than live with. Today their only options are `pause`
(bounded, and it relaxes *everything*) or not running a kill switch at all. Either way
there is no protection exactly when it matters.

What these users need guaranteed is narrower: **a short list of destinations must
never be reached except through the tunnel.** Examples are a messaging service's
servers, a work VPN's internal range, or a site whose operators must not see the real
IP. Everything else may use the real connection.

[ADR-0001](0001-single-guard-mode.md) deleted the previous second mode on the grounds
that it was "a strictly weaker product". Any second mode therefore has to show why it
is not that product again.

## Decision

Add **selective mode**, chosen explicitly in config, never selected at runtime:

```json
"vpn": {
  "protect": {
    "mode": "selective",
    "destinations": ["203.0.113.0/24", "198.51.100.7", "2001:db8::/32"]
  }
}
```

In selective mode the daemon installs a standing ruleset in which **the listed
destinations can leave only through a tunnel interface**, and all other traffic is
untouched. The posture is reported as **PROTECT** (`posture: "protect"`,
`print-rules --mode protect`). User-facing text always says "Protecting N
destinations — other traffic is NOT guarded".

With no `vpn.protect` block, or `mode` absent or `"off"`, nothing changes: the guard
behaves exactly as today and every existing ruleset is byte-identical.

### Ruleset shape (same on all three OSes)

Default-deny outbound, exactly like the guard, followed by passes:

1. loopback;
2. the **concrete** tunnel interfaces, for all destinations;
3. the VPN endpoints, for all interfaces. Endpoint passes come before anything
   protect-related, so a guarded prefix can never cut the tunnel's own handshake;
4. **every destination NOT in the guarded set**, for all interfaces. This is the
   complement of the list.

nftables, as implemented (`table inet dezhban`, chain `output`, `policy drop` as today):

```
add rule inet dezhban output oifname "lo" accept
add rule inet dezhban output oifname { "tun0" } accept
add rule inet dezhban output ip daddr { <endpoints> } accept
add rule inet dezhban output ip daddr != { 192.0.2.0/24, 198.51.100.7 } accept
add rule inet dezhban output ip6 daddr != { 2001:db8::/32 } accept
```

The guarded set is **inline**, not a named set as first sketched. A named set can
be flushed on its own, and `daddr != @set` over an empty set passes everything while
the table and its drop policy still look intact to `IsBlocked`. Removing an inline
rule fails closed instead. A family with nothing protected gets
`meta nfproto <family> accept`.

On pf this is a `<dezhban_protect>` table and `pass out quick to ! <dezhban_protect>`.
A table, not an inline list: pf expands `to ! { a b }` into one rule per element
("not a", "not b"), which together match every address.
On Windows it is an Allow rule whose `-RemoteAddress` lists the complement as address
**ranges**. A list of N entries gives at most N+1 ranges per family.

Why this shape, and not "default-accept, then drop guarded destinations except on the
tunnel":

- **Windows cannot express the other one.** Windows Firewall Block rules always beat
  Allow rules, so "block guarded destinations, but allow them on the tunnel" cannot
  be written there. That is why the existing backend already works as default-block
  plus Allow rules.
- **One shape on three OSes**, built by one `PolicyInput.Protect()` constructor, so
  the daemon and `print-rules` cannot disagree. This is the same discipline as the
  existing postures.
- **New interfaces fail closed for guarded traffic.** A link that appears later
  (a USB modem, a second Wi-Fi) is covered without a reload.
- **Verification keeps working unchanged.** `IsBlocked`'s "is dezhban's
  default-deny boundary in place" check still holds, so the existing repair loop
  (`vpn.advanced.verifyInterval`) restores a removed ruleset. What it checks gets a
  protect-specific addition: the protect set or table must be present and non-empty.

### Behaviour in each situation

| Situation | Selective mode does |
|---|---|
| Tunnel up | PROTECT: guarded destinations via the tunnel only; everything else free. |
| Tunnel drops | Still PROTECT. Guarded destinations are cut instantly; nothing else changes. **No automatic redial window**: nothing is cut that a redial needs. |
| No tunnel ever seen (first run, fresh boot) | PROTECT as soon as the list validates (D1), because guarded destinations must be unreachable from the first second. It cannot lock out the host, only the listed destinations. `vpn.armAtBoot`/STANDBY gating does not apply in selective mode. |
| Exit in a blocked country | FULL BLOCK exactly as today (D2). Every byte would otherwise exit through the forbidden country. |
| `switch` / `pause` | Guarded destinations stay protected during every window (D3): rule 4 (the complement pass) is added to the window ruleset instead of an unconditional pass. Windows only matter in selective mode when leaving FULL BLOCK. In plain PROTECT there is nothing to relax, so `pause` says so and does nothing. |
| `panic`, `unblock`, `stop`, `uninstall` | Remove everything, unchanged. `panic` deletes the whole `dezhban` table/anchor/group. It stays lock-free and daemon-free, and the panic-disarm marker blocks re-apply as it does now. |

### Validation (`config.Validate`, before anything is installed)

- Each entry is an IP or CIDR. It is normalised (`Masked()`), de-duplicated, and the
  list is capped at **1024 entries**.
- **Rejected:** `0.0.0.0/0` and `::/0`, and anything broader than **/8 (IPv4) or /16
  (IPv6)**. Two halves of the internet are the default route in disguise, and "protect
  everything" is guard mode.
- **Rejected:** loopback, link-local, multicast and unspecified addresses. They are
  never routed through a tunnel, so protecting them only breaks them.
- **Rejected:** any entry that contains a configured VPN endpoint, from `vpn.endpoints`
  or any profile. It would block the tunnel's own handshake. At runtime, a learned or
  newly resolved endpoint inside a guarded prefix is still passed (rule 3 comes
  first) and is logged as a warning.
- **Rejected:** hostnames. Domains are a later, separate decision (plan Phase 6).
- Tunnel *classes* (interface groups such as `utun`) are never used in selective
  mode: `PolicyInput.Protect` drops them (see Risks). No config key produces one
  today, so there is nothing to reject at load.
- `mode` values other than `"off"` / `"selective"` are errors, not ignored. A
  security setting must never be accepted and then silently discarded.

### CLI and live reload

`dezhban protect add|remove|list`, built on the existing `config-write` control-socket
op. It needs no new socket op and is gated by `control.allowConfigOps` like every other
config write. Root can always edit the config. `vpn.protect.destinations` is a
**live** key: the run loop re-reads it and re-applies in the same turn. Per CLAUDE.md,
that comes with a test showing the *installed policy* changed, not just the field.
Switching `vpn.protect.mode` between `off` and `selective` requires a **restart**: it
changes which state machine runs.

### The exit-country check in selective mode

Found during implementation. The guard's physical link is blocked, so an exit lookup
with the tunnel down simply fails, and an unknown holds. In selective mode the
physical link is open, so the same lookup **succeeds** and measures the user's real
connection; with a blocked home country (the default list includes IR) that would
FULL BLOCK the whole host on every VPN drop. Two guards, both in place:

- the geo-provider addresses are added to the guarded set (`PolicyInput.Protect`),
  so a lookup can only ever go through the tunnel. This is ADR-0006's rule in
  selective form, and it also covers split-tunnel VPNs;
- a reading taken with no tunnel up is discarded as unknown, in case the provider
  addresses could not be resolved.

## Relationship to ADR-0001

ADR-0001 deleted the country-blocklist fallback because it was a strictly weaker
product: **reactive** (no rules at rest), keyed on destination **country**, best-effort
by its own documentation, and meaningful only when the blocked country was the user's
physical location. Selective mode is none of those:

- It is **standing**, not reactive. The rules are in place at rest, so a tunnel drop
  is cut with no leak window, the same guarantee the guard gives, over a smaller set.
- It is keyed on the **tunnel interface**, the guard's own primitive, not on a guess
  about where an address is.
- It is **not** a fallback for the guard and is never chosen automatically. ADR-0001's
  rejected Alternative 1 (choose the mode by whether a tunnel is present) stays
  rejected: a VPN drop must never downgrade an armed guard.

ADR-0001's decision to remove the country-blocklist mode is **not** reversed. What
changes is its sentence "one state machine": there are now two, chosen by
configured intent. On acceptance, ADR-0001's status becomes "accepted, implemented;
amended by ADR-0017", and CLAUDE.md's invariants gain the `protect` posture and mode
strings as stable identifiers.

## Alternatives considered

### Alternative 1: Guarded destinations only as a guard add-on

Keep the guarded destinations tunnel-only even while a switch, redial or pause window
is open in guard mode.

- **Pros**: only *subtracts* from an existing relaxation (the same argument that let
  "hold the line" skip an ADR); no second mode.
- **Cons**: does nothing for the users this ADR is about, who cannot run the guard at all.
- **Why not**: it does not solve the problem. It is a good **follow-up**, and it reuses
  rule 4, so it is deferred as a follow-up (D4) rather than rejected.

### Alternative 2: Default-accept with a drop rule for guarded destinations

- **Pros**: a shorter ruleset on nft/pf; the host fails open if the ruleset is half-loaded.
- **Cons**: Windows cannot express it (Block beats Allow), `IsBlocked`'s semantics change
  per mode, and a new interface would need a reload to be covered.
- **Why not**: two shapes to verify instead of one, and the Windows gap is fatal.

### Alternative 3: Route-based protection (policy routing to the tunnel)

- **Pros**: no firewall rule per destination.
- **Cons**: VPN clients own the routing table and rewrite it on every connect;
  dezhban would fight them. Routes also fail open when the tunnel is gone: the kernel
  falls back to the default route.
- **Why not**: fail-open by construction.

### Alternative 4: Do nothing; tell users to use `pause`

- **Pros**: no new code, ADR-0001 untouched.
- **Cons**: `pause` relaxes everything for up to 30 minutes, and users who need the
  real connection all day will stop using dezhban.
- **Why not**: zero protection is worse than protecting what matters.

## Consequences

### Positive

- Users who cannot live behind a whole-host guard get a fail-closed guarantee for the
  destinations that matter, instead of nothing.
- No new firewall primitive: the same default-deny boundary, tunnel pass, endpoint
  pass, verifier and `panic` path. Every backend gains one rule kind.
- Default behaviour, configs and goldens are unchanged. Selective mode is opt-in by an
  explicit key.

### Negative

- **Two state machines again.** `docs/concepts/modes.md` gains a section titled
  "Selective mode is weaker than guard mode". The setup wizard does **not** offer it
  in this phase: config file and `protect add` only.
- **Other traffic is not guarded at all.** That includes DNS: lookups of protected
  hostnames can still go out over the real connection and reveal what you look up.
  This is documented, not fixed.
- **Fork-only divergence** from upstream in `firewall`, `runner`, `config`, `state`
  and `render`. Cherry-picking upstream fixes in those packages gets harder.
- **The macOS menubar app is frozen** (owner decision, 2026-12-03). It does not know
  the `protect` posture and may show it wrongly. In selective mode, the CLI
  (`status`, `monitor`) is the authority.

### Risks

- **A non-VPN tunnel carrying guarded traffic.** In guard mode an interface group
  is safe because anything it carries is re-encapsulated onto a blocked physical link.
  In selective mode the physical link is open, so a pass on a tunnel that is not the
  VPN (a second VPN, an overlay network) would let guarded traffic out unprotected.
  Mitigations: only concrete interface names, never groups (validated); the
  autodetect rule that a tunnel must have a routable address still applies; documented.
- **Protecting something the VPN needs to come up** (its login or API server, a
  subscription host, the resolver it bootstraps with). That is a VPN lockout, not a
  host lockout. Mitigations: the endpoint-overlap check, a `doctor` check for it,
  `protect remove` / `panic` as the way back, and documentation.
- **An empty or failed protect set must not read as "protected".** The verifier treats
  a missing set as rules missing and repairs it. `status` never says "protecting" when
  the set did not load.
- **Complement size on Windows.** At most 1025 ranges per family with the 1024-entry
  cap. The PowerShell command line must handle it; this is covered by a golden test
  at the cap.

## Owner decisions (2026-12-03)

- **D1 — arm before any tunnel was seen: yes.** Not ADR-0002's STANDBY gating, which
  would leave guarded destinations reachable over the real connection on a fresh
  install and after every boot until the VPN first connects.
- **D2 — blocked exit country: FULL BLOCK of the whole host, as today**, not a cut of
  only the guarded destinations.
- **D3 — windows never lift protection.** Guarded destinations stay tunnel-only
  during every window; `pause` does nothing in plain PROTECT. To reach one without the
  VPN, remove it from the list.
- **D4 — guard add-on (Alternative 1): a later follow-up**, not this phase.
