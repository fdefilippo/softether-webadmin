# softether-webadmin

A web interface for administering a [SoftEther VPN Server](https://www.softether.org/)
without `vpncmd` or the Windows-only VPN Server Manager.

One small daemon runs next to each VPN server, talks to the server's JSON-RPC API on the
loopback interface, and serves an HTTPS web interface for the server administrator and for
the Virtual Hub Administrators. It is a single Go binary with no runtime dependencies:
server-side templates and htmx, no JavaScript build, English and Italian.

![Overview](docs/screenshots/01-dashboard.png)

## Status

Work in progress: the goal is everything SoftEther VPN Server Manager can do. Today the
panel covers:

- **Server**: dashboard, TCP listeners, SSL certificate (upload, self-signed, download),
  encryption algorithm, protocols (OpenVPN, MS-SSTP, WireGuard, L2TP/IPsec, EtherIP/L2TPv3)
  with WireGuard client keys and the OpenVPN client configuration.
- **Virtual Hubs**: create, put online or offline, delete; for each Hub a section with
  status, properties (general settings, Admin Options, Extended Options, message to clients),
  users, groups, Security Policies, sessions, the MAC and IP tables, the Access List, the
  Source IP Address Limit List and SecureNAT.
- **Users and groups**: the six authentication types (anonymous, password, user certificate,
  signed certificate, RADIUS, NT domain), expiry, group membership, statistics.
- **Sessions**: the sessions connected to a Virtual Hub (users, Cascade Connections, SecureNAT, Local Bridges,
  Layer 3 Switches), the status of each one, disconnecting a session with a confirmation, and the MAC and
  IP tables with deletion of an entry. SoftEther deletes the first entry with the key it is given
  and the keys can repeat (always for the IPv4 entries of the IP table on 5.x, in some cases on 4.x
  too), so the panel, on any edition, only deletes an entry that its key reaches alone and
  explains why it does not delete the others.
- **Access List**: the packet filter rules of a Virtual Hub (Pass or Discard, IPv4 and IPv6) with
  every field of VPN Server Manager, including users and groups, MAC addresses, TCP state, delay,
  jitter, packet loss and HTTP redirection; add, edit, clone, enable, disable and delete. SoftEther
  only replaces the whole list, so every action is one immediate save of the list, refused when
  someone else changed it since the page was opened, and the rules the action does not touch are
  sent back exactly as read. The **Source IP Address Limit List** (the addresses clients may connect
  from) works the same way. The Admin Options that limit them are respected, and when an option would
  make the server silently drop values from rules (delay, jitter and loss; `include:` and `exclude:`
  users) the panel asks for confirmation first.
- **SecureNAT**: the Virtual NAT and the Virtual DHCP Server of a Virtual Hub, in four tabs. Turn
  SecureNAT on (after the confirmation VPN Server Manager shows) and off; change every setting of
  its configuration window with the same validity rules: virtual host, Virtual NAT, log, Virtual DHCP
  Server and the static routes sent to the clients. SoftEther replaces the whole settings
  structure and zeroes any field a request leaves out, so a save is one call that carries all the
  fields, refused when someone else changed the settings since the page was opened. A group that is
  on is validated whole, as in VPN Server Manager, and what the panel cannot change (a group that is
  off, routes the server does not let it change) goes back exactly as read. The NAT table, the DHCP table and the operating
  status are read-only. The Admin Options `no_securenat`, `no_securenat_enablenat` and
  `no_securenat_enabledhcp`, and the capabilities of the server, are respected and explained.
- **Cascade Connections**, **Local Bridges** and **Virtual Layer 3 Switches**.
- **Virtual Hub Administrator** role: sign in with a Hub's password and manage only that Hub,
  within the limits its Admin Options set.

SoftEther VPN Developer Edition 5.x is the edition the panel is built and tested against.
With SoftEther VPN Stable Edition 4.x everything works except what that edition lacks:
WireGuard, the UDP port list of the protocols, the OpenVPN options and the cipher list. The
Protocols page hides those controls, and the pages built on them say that they need the
Developer Edition.

Still to come: trusted CAs, CRLs,
RADIUS settings and logs, then clustering, DDNS and configuration backup.

| | |
| --- | --- |
| ![Virtual Hubs](docs/screenshots/02-virtual-hubs.png) | ![Users of a Virtual Hub](docs/screenshots/03-hub-users.png) |
| ![Cascade Connection](docs/screenshots/04-cascade.png) | ![Local Bridges](docs/screenshots/05-local-bridge.png) |
| ![User certificate](docs/screenshots/06-user-authentication.png) | ![Security Policy](docs/screenshots/07-security-policy.png) |
| ![Admin Options of a Virtual Hub](docs/screenshots/08-hub-properties.png) | |

## Design choices

- **Next to the server, not a central console.** No accounts or stored credentials of its
  own: you sign in with the SoftEther administrator password (or a Virtual Hub's password),
  which lives only in the in-memory session.
- **Every write is checked.** SoftEther replaces many objects as a whole (users, groups,
  options), so the panel re-reads before writing, sends the complete object, reads it back and
  says so when the server did not apply what was asked. Values the server would accept but
  misbehave on are refused in the form. After each change the server is asked to save its
  configuration to disk.
- **Secrets are write-only.** Passwords, pre-shared keys and private keys are never shown,
  logged or audited.
- **Hardened by default.** HTTPS only, CSRF tokens, a strict content security policy (no inline
  script or style), `HttpOnly`/`Secure`/`SameSite=Strict` cookies, login rate limiting, session
  expiry, an audit log of every write in the journal, and a hardened systemd unit.

## Installation

Packages for Debian 13 (`.deb`) and Enterprise Linux 8, 9 and 10 (`.rpm`), x86_64 and aarch64,
are attached to each [release](https://github.com/fdefilippo/softether-webadmin/releases), with
their `SHA256SUMS`. To build them yourself, `make package` writes them into `dist/` (the CI does
the same; `make deb ARCHES=amd64` for one format and one architecture).

```sh
dpkg -i softether-webadmin_*_amd64.deb      # Debian
dnf install ./softether-webadmin-*.rpm      # Enterprise Linux
systemctl enable --now softether-webadmin
```

The package installs the binary, the systemd unit and `/etc/softether-webadmin/config.toml`.
If SoftEther's `adminip.txt` does not exist, it creates one that allows administration from
loopback only (in `/var/lib/softether`; for other layouts set `adminip_path` and create the file
yourself).

From source (Go 1.27.3 or later):

```sh
make        # static binary for this machine in build/<arch>/softether-webadmin
```

A container image with SoftEther VPN Server and the panel together, for test and development
servers, is in [`packaging/container`](packaging/container).

## First access

On a fresh server the administrator password is empty, so reaching the web interface must not
be enough to take it over. The daemon writes a one-time setup token; read it as root:

```sh
softether-webadmin setup-token
```

Open `https://127.0.0.1:9443/`, enter the token and choose the administrator password.

## Windows

The Windows version is new: feedback and bug reports are welcome. Download
`softether-webadmin-<version>-setup.exe` from the [release][releases] and run it as
administrator. It is not code-signed, so SmartScreen warns. Before choosing "More info", then
"Run anyway", check that the file's SHA-256 is the one in `SHA256SUMS` from the same release:

```powershell
(Get-FileHash .\softether-webadmin-<version>-setup.exe -Algorithm SHA256).Hash
```

First access: from an elevated PowerShell prompt run

```powershell
& "$env:ProgramFiles\softether-webadmin\softether-webadmin.exe" setup-token
```

(this is the default install folder; the last page of the installer shows the same program and
subcommand), then open `https://127.0.0.1:9443/`, enter the token and choose the administrator
password.

What the installer sets up:

- The program goes into Program Files; configuration, data and logs into
  `%ProgramData%\softether-webadmin`, readable only by SYSTEM and Administrators. An existing
  folder there that other accounts own or can write to (for example one made by hand) is moved
  aside to `softether-webadmin.untrusted-<date-time>`: check its `config.toml` before copying
  it back.
- `adminip.txt`, loopback only, in the SoftEther VPN Server folder, only if the file is
  missing. The folder is found from the `SEVPNSERVERDEV` service (Developer Edition) or the
  `SEVPNSERVER` service (Stable Edition).
- The `softether-webadmin` service: LocalSystem, automatic start, restarted on failure.
- Upgrade: run the new setup.exe; configuration and data are kept. Uninstall keeps
  `%ProgramData%\softether-webadmin` and `adminip.txt`.

Logs: `%ProgramData%\softether-webadmin\log\softether-webadmin.log` and Event Viewer (Windows
Logs, Application, source `softether-webadmin`); the setup token never goes to the Event Log.
If the service does not start (for example after a mistake in `config.toml`), the reason is in
the Event Log. In `config.toml` write Windows paths with single quotes (`'C:\path'`); if you
move `state_dir`, `runtime_dir` or `log_file`, use folders that do not exist yet. Links and
junctions in those paths are refused.

[releases]: https://github.com/fdefilippo/softether-webadmin/releases

## Configuration

`/etc/softether-webadmin/config.toml`; every key is optional and listed with its default in
[`packaging/config.toml`](packaging/config.toml). The most common:

| Key | Default | Meaning |
| --- | --- | --- |
| `listen` | `127.0.0.1:9443` | Address of the web interface |
| `tls_cert`, `tls_key` | self-signed | HTTPS certificate and key |
| `softether_url` | `https://127.0.0.1:5555/api/` | JSON-RPC endpoint of the VPN server |
| `adminip_path` | `/var/lib/softether/adminip.txt` | SoftEther's remote-administration allow list |
| `session_idle`, `session_max` | `30m`, `8h` | Session expiry |
| `log_level` | `info` | `debug`, `info`, `warn` or `error` |

Set `listen` to an address of your management network to reach the panel from another host.
It must **never be exposed to the internet**.

## Trust model

- **`adminip.txt` authorizes addresses, not processes.** With loopback only, no remote host can
  administer the server, but any local process can still try the JSON-RPC API. The panel warns on
  every page when the file is missing or allows other addresses, and offers an explicit
  "restrict to loopback" action.
- **The server certificate is pinned.** The first connection pins the SHA-256 fingerprint of the
  vpnserver certificate (or pin it yourself with `softether-webadmin trust-server-cert`).
  Afterwards no credentials are sent to a server with a different certificate; a certificate
  changed from outside the panel must be re-trusted on the host.
- The daemon runs as root because `adminip.txt` lives in a root-only directory; the systemd unit
  locks everything else down.

## Tests

```sh
go test ./...                                         # unit tests, against a fake server
go test -tags integration ./test/integration/...      # against a real vpnserver container
```

The integration tests run `docker.io/softethervpn/vpnserver:5.2.5189` with podman or docker
(`CONTAINER_ENGINE=podman|docker`; another image with `VPNSERVER_IMAGE`).
`TestRealStableEdition` also runs the Stable Edition, `docker.io/softethervpn/vpnserver:v4.42-9798-rtm`.

On Windows the tests of the access rights, service and installer code need an elevated prompt.
`make windows` cross-builds `softether-webadmin.exe`; `make setup` also builds the installer with
Inno Setup 6.4 or later, for example from a container, with the `:innosetup6` tag or a newer
one:

```sh
make setup ISCC='podman run --rm --userns=keep-id -v $(CURDIR):/work:Z docker.io/amake/innosetup:innosetup6'
```

## License

GPL-3.0-or-later, see [`LICENSE`](LICENSE). Copyright (C) 2026 Francesco Defilippo.

SoftEther VPN is not part of this program and stays under the Apache License 2.0, as do the
parts of this repository that come from it: the RPC stubs in
[`third_party/softether-rpc`](third_party/softether-rpc), from which `internal/rpcapi` is
generated, and SoftEther's error texts in `internal/web/assets/softether-errors`. htmx
([`third_party/htmx`](third_party/htmx)) keeps its Zero-Clause BSD licence.
