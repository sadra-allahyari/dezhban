# Changelog

All notable changes to **this fork of dezhban** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Releases are cut with the manually-dispatched `release` workflow, which rewrites
the `## [Unreleased]` section below into a versioned entry — see
[docs/contribute/releasing.md](docs/contribute/releasing.md). Keep `## [Unreleased]`
current as you land changes.

This fork starts from upstream [dezhban](https://github.com/Behnam-RK/dezhban) `main`
at commit `602ae5d1f30ac34b83445df2f2500f3a662bb71a` (upstream v0.15.1). Changes
before that point are in
[upstream's changelog at the fork point](https://github.com/Behnam-RK/dezhban/blob/602ae5d1f30ac34b83445df2f2500f3a662bb71a/CHANGELOG.md).

## [Unreleased]

### Added

- **Selective mode: guard only a list of destinations.** With
  `vpn.protect.mode: "selective"`, the IPs and CIDR ranges in
  `vpn.protect.destinations` can leave the machine only through the VPN tunnel; if
  the VPN is down they are unreachable, and **all other traffic is not guarded** and
  keeps using your normal connection. It is for people who cannot run the whole
  machine behind the VPN. It is off by default, and without the new keys nothing
  changes: same rules, same behaviour. Read
  [why it is weaker than the guard](docs/concepts/modes.md#selective-mode-is-weaker-than-guard-mode)
  before turning it on. Design: [ADR-0017](docs/adr/0017-selective-mode.md).
  - Protects from the first second, even before the VPN has ever connected; it
    cannot lock you out, only cut the listed destinations.
  - A blocked exit country still cuts the whole machine (FULL BLOCK). `switch` and
    `pause` never lift protection; no automatic redial window opens.
  - `dezhban protect list|add|remove` manage the list, applied live.
    `print-rules --mode protect` shows the ruleset. `status` says "Protecting N
    destinations" and always adds "Other traffic is NOT guarded".
  - The list is checked at load: IPs and CIDRs only (no domain names yet), nothing
    broader than /8 or /16, no loopback, link-local or multicast, nothing that
    contains a VPN server address, at most 1024 entries.
  - The macOS menubar app does not know this mode yet; use `dezhban status`.

- **Autodetect recognises the TUN devices of v2rayN and Xray.** Interfaces whose
  names start with `singbox` (v2rayN's TUN mode creates `singbox_tun`) or `xray`
  (Xray's TUN inbound, `xray0`) are now treated as VPN tunnels, under the same
  "up and has a routable address" check as every other tunnel. Before, these
  clients were only guarded if you listed the interface in `vpn.tunnelInterfaces`
  by hand. Diagnostic bundles redact these names, as they already did for any
  non-generic interface name.
- **[docs/usage/clients.md](docs/usage/clients.md)**: which VPN clients' tunnels
  are recognised on which OS, how sure we are about each (most cells are not yet
  verified on a real machine), the known gaps (WireGuard tunnels named after their
  config file, e.g. `home`), and why proxy-only mode cannot be guarded.

### Changed

- **This is now a fork of dezhban**, maintained separately from upstream. It keeps
  upstream's license (Hippocratic License 3.0 (Core) with the Dezhban named-entity
  restriction); `LICENSE` and the README say the code has been modified and by whom.
- **Self-upgrade is off until the fork has its own release signing key.**
  `dezhban upgrade check`, `upgrade download` and `upgrade apply` refuse with
  "self-upgrade is disabled in this build" before making any network request, and
  the macOS app's background update check reports nothing. The build no longer
  trusts upstream's release key, so it can never install upstream's releases over
  the fork. `upgrade can-activate` is unchanged. See
  [docs/usage/upgrade.md](docs/usage/upgrade.md).
