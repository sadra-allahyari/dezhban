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
