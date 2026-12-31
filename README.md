# softether-webadmin

A web interface for administering a [SoftEther VPN Server](https://www.softether.org/)
without `vpncmd` or the Windows-only VPN Server Manager.

One small daemon runs next to each VPN server, talks to the server's JSON-RPC API on the
loopback interface, and serves an HTTPS web interface for the server administrator and for
the Virtual Hub Administrators. It is a single Go binary with no runtime dependencies:
server-side templates, htmx and one small script, no JavaScript build, English and Italian.

![A tour of the panel: sign in, Virtual Hubs and users, a new Local Bridge, a WireGuard client with its QR code, Italian](docs/screenshots/tour.gif)

## What it does

The goal is everything SoftEther VPN Server Manager can do, page by page, with the same names.
Today the panel covers:

- **Server**: overview, TCP listeners and UDP ports, the list of the TCP/IP connections of the
  server (details, disconnect), SSL certificate (upload, self-signed, download), encryption
  algorithm, protocols: OpenVPN (options and the configuration for the
  clients), MS-SSTP, L2TP/IPsec, EtherIP/L2TPv3 and WireGuard; the log files of the server and of
  every Virtual Hub (list, search, download) and sending the logs to a syslog server; backup and
  restore of the server configuration: download with a fingerprint, and a restore from a file in two
  steps (the file is checked and its effects shown, the current configuration must be downloaded
  first, the server restarts and the result is verified), and "Restore to Factory Default", which
  erases the configuration, restarts the server and sets the administrator password again at once,
  so the server is never left for the taking; the Internet services: which functions
  contact servers on the Internet, Dynamic DNS (status, hostname, proxy), VPN Azure, NAT Traversal,
  Keep Alive, and VPN over ICMP and DNS. Dynamic DNS and NAT Traversal are switched on and off with a
  change of only those lines of the configuration file and one restart of the server, after the
  current configuration has been downloaded.
- **WireGuard**: the server's public key, pre-shared key and public address; for each Virtual Hub
  the network of its clients and the list of their keys. **New client** makes the key pair,
  gives the client a free address of the pool and shows its configuration file and QR
  code once; a key made elsewhere can be imported. The panel warns when the Hub has no way out
  of the VPN (no Local Bridge, Cascade Connection, Layer 3 Switch or SecureNAT).
- **Virtual Hubs**: create, put online or offline, delete; for each Hub its status, properties
  (general settings, Admin Options, Extended Options, message to the clients, RADIUS server, log
  settings), its log files (list, search, download), users, groups, Security Policies, sessions with
  the MAC and IP tables, Access List, Source IP Address Limit List, trusted CAs (list, view,
  download, add from a PEM or DER file, delete), revoked certificates (list, add, edit, delete,
  load the fields from a certificate), creation of certificates (self-signed or signed by another
  certificate, as a ZIP archive with PEM files or as a PKCS#12, to download, to add to the trusted
  CAs or to give to a user; the key is downloaded once and never stored) and SecureNAT
  (Virtual NAT, Virtual DHCP Server, NAT and DHCP tables).
- **Users and groups**: the six authentication types (anonymous, password, user certificate,
  signed certificate, RADIUS, NT domain), expiry, group membership, statistics.
- **Cascade Connections**, **Local Bridges** (on a VPN Server on Windows also the VLAN Transparency
  Setting of the network adapters) and **Virtual Layer 3 Switches**.
- **Easy Setup**: the wizard VPN Server Manager offers on a new server. It prepares the server as a
  Remote Access VPN Server, a Site-to-site VPN Server (center or edge) or both: it deletes what the
  server holds, creates one Virtual Hub and lists the tasks that are left, each with its current
  state and a link to its page.
- **Virtual Hub Administrator** role: sign in with a Hub's password and manage only that Hub,
  within the limits its Admin Options set.
- **Clustering**: make the server a Cluster Controller or a Cluster Member Server (or a Standalone
  Server again), with a confirmation that says what is lost and wants a download of the
  configuration first; the Cluster Member List on the controller and the connection to the
  controller on a member.

Still to come: encrypting the backup file and scheduled backups.

SoftEther VPN Developer Edition 5.x is the edition the panel is built and tested against.
With the Stable Edition 4.x everything works except what that edition lacks (WireGuard, the
UDP port list, the OpenVPN options and the cipher list): those controls are hidden, and the
pages built on them say that they need the Developer Edition.

## Design choices

- **Next to the server, not a central console.** No accounts or stored credentials of its
  own: you sign in with the SoftEther administrator password (or a Virtual Hub's password),
  which lives only in the in-memory session.
- **Every write is checked.** SoftEther replaces many objects as a whole (users, groups,
  options, the Access List, the SecureNAT settings), so the panel re-reads before writing,
  sends the complete object with what you did not touch exactly as read, and refuses the save
  when someone else changed the object since the page was opened. It reads the result back and
  says so when the server did not apply what was asked. Values the server would accept but
  misbehave on are refused in the form. After each change the server is asked to save its
  configuration to disk.
- **The server's quirks are explained, not hidden.** For example SoftEther deletes the first
  entry of the MAC or IP table with the key it is given, and the keys can repeat: the panel only
  deletes an entry that its key reaches alone, and says why it does not delete the others.
- **Secrets are write-only.** Passwords, pre-shared keys and private keys are never shown,
  logged or audited. The configuration of a new WireGuard client, which holds its private key,
  is shown once and not kept.
- **One action at a time.** While an action waits for the server, a veil with a spinner covers
  the page and a second submit is not sent. Without JavaScript the forms work the same.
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

The form has a switch, on by default, that leaves TLS 1.3 as the only version the VPN Server
accepts: the server restarts once, right after the password is set. Turn it off if the server
already has clients that cannot use TLS 1.3 (SoftEther clients built with an OpenSSL older than
1.1.1, SSTP of Windows before Windows 11, old servers in a Cascade Connection or a cluster).

## Windows

Feedback and bug reports on the Windows version are welcome. Download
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

## Known issues

- **OpenVPN and WireGuard on the same UDP ports.** SoftEther 5.2 asks OpenVPN first whether a
  new UDP client is its own, and OpenVPN's check accepts about 9 WireGuard handshakes in 256:
  such a WireGuard client connects only after about half a minute. The panel warns when both
  protocols are on; turning OpenVPN off avoids it. The fix is proposed upstream in
  [SoftEtherVPN#2365](https://github.com/SoftEtherVPN/SoftEtherVPN/pull/2365).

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
