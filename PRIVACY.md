# 51DDNS OpenWrt client privacy notice

Local review candidate, 2026-12-14

This notice describes the data processed by the open-source 51DDNS OpenWrt
client when it is connected to the commercial 51DDNS service operated by Shake
Cloud Inc. The control plane is vendor-hosted at `api.51ddns.com` and is not part
of this repository.

## Data processed

The client may send the following data to the 51DDNS control plane:

- the account token and the device credential used to authenticate requests;
- a random local installation identifier and the server-assigned device ID;
- the device platform, agent version, online state, and public IP address;
- the active plan and service capability status; and
- tunnel and route metadata required to generate and operate the requested FRP
  connections, plus limited diagnostics needed to troubleshoot failures.

The agent does not scan or upload arbitrary personal files from the router.
The protection of traffic carried through a tunnel depends on the application
protocol. Use end-to-end encryption such as HTTPS or SSH.

## Remote configuration and trust

The operator chooses relay endpoints and public mappings for requested
services. The agent checks each requested protocol, numeric IP and port
against permissions set on the router. It does not send the local permission
list to the API. The operator can observe which tunnels connect. Grant only
services you intend to share. Stopping the agent terminates its managed
tunnels. Losing contact with the control plane can leave existing tunnels
running until the local offline deadline. See [local permissions](README.md#grant-access-locally).

## Local storage

UCI stores the account token and permissions in `/etc/config/51ddns`.
The service copies the token to `/etc/51ddns/device.token`. Device and
installation IDs are also stored under `/etc/51ddns`. Protect configuration
backups, which may include these files. Package removal may leave them on
disk. The temporary directory `/var/lib/51ddns` contains sensitive runtime
configuration and local status, including permitted targets in use. Do not
attach these files to public reports.

## Purpose, disclosure, and requests

The data is used to authenticate devices, provide remote-access features,
maintain service reliability, investigate failures, perform security auditing,
and prevent abuse. 51DDNS does not sell client telemetry as personal data. Data
may be processed by infrastructure providers needed to operate the service or
disclosed when required by law.

Users can disable or delete a device in the 51DDNS console. Account, access, and
data-deletion requests can be sent to `info@51ddns.com`.
