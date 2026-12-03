# VPN client compatibility

dezhban guards by **tunnel interface**: traffic may leave the machine only through
the virtual network interface your VPN client creates. It works with any client
that creates one, whatever the protocol. This page says which clients it
recognises on its own, and how sure we are.

**Most cells below have not been checked on a real machine.** A cell says
*verified* only when someone connected that client on that OS and confirmed it
with `dezhban detect-vpn`. Everything else is what the client's documentation or
public bug reports say, or what the OS forces. If you can fill in a cell, see
[Help fill this table](#help-fill-this-table).

## How dezhban recognises a tunnel

Autodetect (`vpn.autoDetect`, on by default) looks at every network interface and
treats one as your VPN tunnel only when **all** of these hold:

1. It is up and is not loopback.
2. Its **name** matches a tunnel pattern (case-insensitive):
   - starts with `utun`, `tun`, `tap`, `wg`, `ipsec`, `nordlynx`, `proton`, `gpd`,
     `singbox` or `xray`, or
   - contains `wireguard`, `openvpn`, `tap-windows`, `tunnel` or `vpn`.
3. It has a routable (global-unicast) address. This is what keeps macOS's own
   `utun0`–`utun3` (AirDrop, iCloud Private Relay, Handoff) out.

Being point-to-point is **not** enough, on purpose: PPPoE and cellular links are
point-to-point too, and treating one as a tunnel would leave your real connection
open. That is also why `ppp` is not a pattern.

What the name is depends on the OS:

- **Linux**: the kernel name, as `ip link` shows it (`tun0`, `wg0`).
- **macOS**: always `utunN` for a client using Apple's NetworkExtension, which is
  nearly every app. Recognised by name; the address check does the rest.
- **Windows**: the adapter's **friendly name**, the one in Network Connections and
  in `Get-NetAdapter`'s `Name` column. It is **not** the driver description
  (`InterfaceDescription`). This matters for WireGuard, see below.

Anything autodetect misses can be pinned by name with `vpn.tunnelInterfaces` (see
[config.md](config.md)). A pinned name is always guarded and never pruned. On
Windows the name must match the adapter's friendly name exactly.

## Compatibility table

"Detected" means autodetect recognises the name without any config. "Basis"
says how the name is known:

- *verified*: observed by a maintainer with `dezhban detect-vpn`.
- *documented*: the client's or OS's own documentation says so.
- *reported*: seen in public bug reports or forum posts, not by us.
- *assumed*: what the OS forces or the platform convention produces; nobody checked.
- *unknown*: we do not know the name.

| Client | OS | Tunnel interface name | Detected | Basis | Notes |
|---|---|---|---|---|---|
| WireGuard (wg-quick) | Linux | named after the config file: `wg0.conf` → `wg0` | only if the name starts with `wg` | documented | `home.conf` → `home` is **missed**; rename the file or pin `vpn.tunnelInterfaces`. |
| WireGuard app | macOS | `utunN` | yes | assumed | NetworkExtension client. |
| WireGuard for Windows | Windows | the tunnel's own name (e.g. `office`) | only if that name matches a pattern (e.g. `wg-office`, `office-vpn`) | assumed | "WireGuard Tunnel" is the driver **description**, which dezhban does not read. A tunnel called `office` is **missed**: pin it. Unverified. |
| OpenVPN | Linux | `tun0` (or `tap0` with `dev tap`) | yes | documented | |
| OpenVPN Connect / Tunnelblick | macOS | `utunN` (`tunN`/`tapN` with Tunnelblick's legacy kext) | yes | assumed | |
| OpenVPN 2.6 / OpenVPN Connect | Windows | `OpenVPN Wintun`, `OpenVPN TAP-Windows6`, `OpenVPN Data Channel Offload` | yes, if the adapter keeps the installer's name | assumed | Adapters renamed by hand (e.g. to `Ethernet 3`) are missed. Unverified. |
| sing-box, TUN inbound | Linux | `interface_name`; auto-selected if empty, seen as `tun0` | yes when auto, or when your name matches a pattern | reported | A custom `interface_name` such as `box` is missed: pin it. |
| sing-box, TUN inbound | macOS | `utunN` | yes | assumed | macOS allows no other name. |
| sing-box, TUN inbound | Windows | `interface_name`; auto default unknown | unknown | unknown | Check with `Get-NetAdapter`. |
| v2rayN, TUN mode | Linux | `singbox_tun` | yes | reported | v2rayN runs the sing-box core for TUN. |
| v2rayN, TUN mode | Windows | `singbox_tun` | yes | reported | Unverified. |
| v2rayN, TUN mode | macOS | `utunN` | yes | assumed | |
| Xray, TUN inbound | Linux | `xray0` by default | yes | documented | |
| Hiddify, TUN / VPN mode | macOS | `utunN` | yes | assumed | |
| Hiddify, TUN / VPN mode | Linux | unknown | unknown | unknown | Uses the sing-box core. |
| Hiddify, TUN / VPN mode | Windows | unknown | unknown | unknown | Uses the sing-box core. |

Clients not listed are not unsupported: if the client creates a tunnel interface,
dezhban can guard it, by autodetect or by pinning its name.

## Proxy-only mode is not supported

Clients built on sing-box or Xray (Hiddify, v2rayN and others) can run without a
tunnel interface, as a local SOCKS or HTTP proxy, often called "system proxy" or
"proxy mode". **dezhban cannot guard that.** There is no tunnel interface, so
there is nothing for the guard to pass traffic through. Only applications that
honour the proxy setting use the VPN at all; everything else goes out your real
connection.

Use the client's **TUN mode** (Hiddify: "VPN" mode; v2rayN: "Enable Tun") with
dezhban. If you only ever use proxy mode, dezhban stays in STANDBY and enforces
nothing. If you switch from TUN mode to proxy mode while the guard is on, dezhban
sees the tunnel go away and treats it as a VPN drop.

## Help fill this table

You need the client installed and connected in **TUN mode**. None of these
commands changes your firewall.

1. Connect the client in TUN mode and wait until it says it is connected.
2. List every interface, so names autodetect missed show up too:
   - Linux: `ip -br addr`
   - macOS: `ifconfig | grep -E '^[a-z]|inet '`
   - Windows (PowerShell): `Get-NetAdapter | Format-Table Name, InterfaceDescription, Status`
3. Run `dezhban detect-vpn`. It lists only the interfaces autodetect recognised.
4. Run `dezhban doctor` and `dezhban monitor` (stop `monitor` with Ctrl-C after a
   few lines).
5. Disconnect the client and run `dezhban detect-vpn` again. The tunnel should be
   gone.

Report the client name and version, the OS and version, the tunnel's name from
step 2, and whether step 3 listed it. **Before you share the output anywhere
public, remove your public IP addresses and your VPN server's address.**
`dezhban report` writes a redacted bundle if you would rather share that.
