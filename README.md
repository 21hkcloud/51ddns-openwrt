# 51DDNS client for OpenWrt

This repository contains the open-source OpenWrt client for the commercial,
vendor-hosted 51DDNS remote-access service. The client connects to
`https://api.51ddns.com`; the 51DDNS control plane is not included in this
repository and cannot currently be self-hosted.

## What the client does

After a local administrator enables the service and supplies an account
token, the agent takes these steps.

1. creates or restores a stable local installation identifier;
2. registers the router with the 51DDNS control plane;
3. reports basic device and public-address status;
4. retrieves the requested relays and routes for the device
5. builds fresh `frpc` configurations for locally permitted services only.

## Grant access locally

An empty list blocks all forwarding, including on upgrade. In LuCI, open
**Services → 51DDNS Remote Access**, add only the services you intend to
share, and select **Save & Apply**. Each rule grants exactly one FRP protocol,
numeric IP address and port. Router and loopback targets also require
**Allow access to this router**. This applies to reserved router subdomains
too. Never enable that option just to reach a different device.

Equivalent entries in the existing UCI section `config agent 'main'` in
`/etc/config/51ddns` could look like this.

```uci
    list allow_forward 'http://192.168.5.10:8080'
    list allow_forward 'tcp://[fd00::10]:9000'
    option allow_router '0'
    option offline_seconds '300'
```

Use HTTP, HTTPS or TCP, with no more than 64 entries. Use the protocol in
the tunnel configuration. For example, an SSH service uses a TCP tunnel.
DNS names, wildcard addresses, IPv4-mapped IPv6, link-local addresses,
paths and port ranges are unsupported. Apply UCI edits with a service
reload. Removing permission and applying the change stops the old tunnel
processes, including open connections. Other approved services may reconnect.

The service operator still chooses public names, public ports, clients and
relay endpoints for permitted destinations. Granting a target can expose
the whole service on that socket, including any secondary access the
service itself provides. Use strong application authentication and encryption.
An enabled agent still contacts the service when no forwarding is permitted.

If the control service is unreachable, existing connections may continue
for the remaining offline period measured from the last accepted refresh
(default 300 seconds, permitted range 10–3600). A rejected identity,
invalid configuration or explicit removal stops affected tunnels on
receipt. A restart requires a fresh configuration. The LuCI status reports
local decisions and child processes. Verify public availability separately.

## Disable and protect credentials

Clear **Enable** and select **Save & Apply** to stop the service. Before
returning to an older package, disable the UCI setting, stop the service,
disable startup, and verify both the agent and its children have exited.
Older packages do not enforce local permissions. Keep them disabled.

The init script requests an unprivileged `ddns51` account, a procd jail
and `no_new_privs`. Without ujail, the process can run outside a jail.
LuCI reports the observed NoNewPrivs flag separately. Protect UCI, device
files and sysupgrade backups as described in [the privacy notice](PRIVACY.md).

## Packages

The separate OpenWrt recipe builds this agent from Go source and depends
on a TOML-capable `frpc` (0.52.0 or newer). It does not fetch a precompiled
agent executable.

The LuCI interface is maintained separately for submission to the official
[`openwrt/luci`](https://github.com/openwrt/luci) feed. It is intentionally not
bundled in this agent source archive.

## Build from source

Run the unit suite with Go 1.23 or later. Use the separate packaging
recipe in an OpenWrt SDK with the matching source archive.

```sh
go test ./...
make package/feeds/packages/51ddns-agent/compile V=s
```

## Data and privacy

The client sends the account/device credential, installation and device
identifiers, platform and agent version, public IP address, operational status,
and tunnel configuration metadata needed to provide the service. It does not
scan or upload arbitrary files from the router. Traffic content visible to a
relay depends on the protocol selected by the user; use end-to-end encrypted
protocols such as HTTPS and SSH whenever possible.

See [PRIVACY.md](PRIVACY.md) for the English client privacy notice.

## Links

- Service website: https://www.51ddns.com/
- User console: https://console.51ddns.com/
- Support and data requests: info@51ddns.com
- Client license: [Apache-2.0](LICENSE)

The Apache-2.0 license applies to the client source and packaging files in this
repository. It does not cover the 51DDNS control plane, billing system,
administration console, or partner portal.
