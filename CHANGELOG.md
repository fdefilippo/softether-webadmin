# Changelog

Notable changes of each release. The section of a version is copied into its GitHub release,
so every tag `vX.Y.Z` needs a `## [X.Y.Z]` section here before it is pushed.

## [0.1.7] - 2026-12-11

### Added

- **WireGuard: exit of the Hub.** The panel reads whether the Hub has a way out of the VPN: a Local
  Bridge, a Cascade Connection, an interface of a Virtual Layer 3 Switch or SecureNAT on (what is
  configured, not the state of the moment). With none, the Network form and the Clients tab warn
  that the clients reach only the other sessions of the Hub, with a link to the Local Bridges, and
  **New client** warns next to "all traffic" that the device loses internet while it is connected.
  With a Local Bridge or a Cascade Connection and the SoftEther factory gateway (192.168.30.1/24) a
  warning asks for the router of the network the Hub is connected to. Nothing is blocked.
- **Listeners page with TCP and UDP cards.** The UDP card says which protocols use the UDP ports now
  (OpenVPN, WireGuard, both, or none), has the form of the ports, and reads its own errors without
  hiding the TCP card. On the Stable Edition it shows the text that sends to vpncmd.
- **Warning for OpenVPN and WireGuard on the same UDP ports**, on the UDP card and the Server tab of
  WireGuard: SoftEther 5.2 asks OpenVPN first, so it sometimes takes a new WireGuard client for
  OpenVPN and the connection starts only after about half a minute (measured: 11 of 300 new clients
  with OpenVPN on, 0 of 300 with it off). Turning OpenVPN off also turns it off over TCP. The
  integration test `TestRealWireGuardOpenVPNDetection` measures it.
- **Veil while an action runs.** Pressing the button of any action covers the page with a veil
  and "Working…" in the middle until the next page arrives (creating a Local Bridge takes a few
  seconds); the page under it does not take clicks or keys, and a second submit is not sent. Back
  and forward from the browser cache show the page without it. Without JavaScript the actions work
  as before.

### Changed

- **Proposed gateway of the Hub network for WireGuard**: SecureNAT on, its virtual host and the pool
  after the DHCP range, as before; otherwise the first Layer 3 Switch interface of the Hub, its
  address and mask, without a pool; otherwise the current values of the Hub. The gateway warning for
  SecureNAT no longer presents SecureNAT as the remedy.
- **UDP ports moved from Protocols to Listeners**: `POST /server/listeners/udp` replaces
  `POST /server/protocols/ports` (same checks, same conflict and uncertain-outcome handling, same
  audit action `udp_ports_changed`). The label "Porte UDP per OpenVPN" is gone: every UDP port
  serves OpenVPN and WireGuard. The Protocols page keeps a row with the current ports and a link to
  Listeners; the WireGuard warning for no UDP port links there too.
- The container script `packaging/container/deploy.sh` starts the container with `NET_ADMIN`,
  `NET_RAW` and `/dev/net/tun`, which the VPN Server needs for Local Bridges (error 84 otherwise).
  `DEPLOY_VPNSERVER_IMAGE` (build argument `VPNSERVER_IMAGE` of the Containerfile) builds the image
  on another vpnserver image, for example one built from the SoftEther sources with a patch.

### Fixed

- The host and port fields of the public address on the WireGuard Server tab are aligned at the
  top: their hints have different heights, and the two inputs are now level.

## [0.1.6] - 2026-12-11

### Added

- **WireGuard** page with two tabs. The **Server** tab keeps the server public key, the pre-shared key
  and a new **public address for the clients** (`host:port`, which SoftEther does not know; the port
  proposed is the first UDP port of the server). The **Client** tab works on one Virtual Hub at a
  time, with a "Missing Hubs" entry for the keys whose Hub does not exist (they can only be deleted).
- **New client**: the panel generates the key pair of the client, adds its public key to the server
  with an address from the pool of the Hub, and shows once the `.conf`, its QR code and a download
  link. The pre-shared key of the server, when there is one, goes into the file; the traffic is all
  of it or only the Hub's network (split tunnel, with a warning), with an optional DNS. The private
  key is never saved (registry, log, audit, URL or browser cache) and a second submit of the form
  creates nothing.
- **Network of the Hub for WireGuard**: the pool of addresses and the gateway and mask the server
  gives to the sessions of the Hub (`DefaultGateway` and `DefaultSubnet`, one `SetHub`), with
  proposed values, validation, and warnings when the range of the SecureNAT Virtual DHCP Server
  touches the pool (also on the SecureNAT Settings tab), when the gateway or mask are not those of
  the SecureNAT virtual host, and when keys have no registered address. The gateway and mask reach
  a session only when it opens.
- **Register address**: for a key without an entry in the panel registry (added with vpncmd), the
  address the device already uses and a name, so that the panel does not give it to another client.
- The panel registry `wireguard.json` in the state directory (mode 0600, never a private key). The
  audit records `wireguard_endpoint_saved`, `wireguard_network_saved`, `wireguard_client_created` and
  `wireguard_address_registered`.

### Changed

- **Import key** chooses the user among the users of the Hub (it was typed by hand) and, when the Hub
  has a pool, assigns, registers and shows an address for the key.

## [0.1.5] - 2026-12-10

### Added

- **SecureNAT** of a Virtual Hub: a "SecureNAT" page in the section of each Virtual Hub, with four
  tabs (Status, Settings, NAT table, DHCP table), for both roles. The Status tab turns SecureNAT on
  (after a confirmation with the text of VPN Server Manager and the settings it would start with) and
  off, says whether it is off, on, or on but waiting for an offline Hub, and shows the operating
  counters while it runs. The audit records `hub_securenat_enabled`, `hub_securenat_disabled` and
  `hub_securenat_saved`, with the changed groups (`host`, `nat`, `dhcp`, `routes`, `log`) in `detail`.
- **Every setting of SecureNAT Configuration** in the Settings tab, with the validity rules of VPN
  Server Manager: the virtual host (MAC, IP address, mask), the Virtual NAT (MTU, TCP and UDP
  timeouts), the log, the Virtual DHCP Server (range, mask, lease, gateway, DNS servers, domain) and
  the static routes sent to the clients, which are normalized as the server does. SoftEther replaces
  the whole structure and puts 0 in every field a request leaves out, so a save is one
  `SetSecureNATOption` with all the fields, sent only if the settings are still the ones the page
  showed (any change, even of another field, is a conflict and nothing is written), with the fields
  of a group that is switched off sent as read, and an uncertain result never repeated. The panel
  never writes values that VPN Server Manager would refuse but the server accepts (an MTU of 9000, a
  timeout of 1 second): in a group that is on every field is validated, even one the user did not
  change, and must be brought into range before saving; in a group that is off such a value is kept
  as read.
- The **NAT table** and the **DHCP table**, read-only, and the Admin Options and capabilities of the
  server respected: `no_securenat` makes the page read-only for the Virtual Hub Administrator,
  `no_securenat_enablenat` and `no_securenat_enabledhcp` keep the Virtual NAT and the Virtual DHCP
  Server from being turned on, and a server without `b_support_securenat`, `b_virtual_nat_disabled`
  (cluster), `b_suppport_push_route_config` or `b_suppport_push_route` gets the matching limit with
  its reason. The note of the Sessions tab and the SecureNAT row of the Hub status link to the page.

### Fixed

- Deleting an entry of the MAC or IP table that the Virtual Hub learns again at once (the address of
  the virtual host of SecureNAT, which keeps sending) said "the entry is still in the table". The
  panel now tells it from an entry that was not deleted by its creation time, and says that it was
  deleted and learnt again from the traffic of the session.

## [0.1.4] - 2026-12-10

### Added

- **Access List** of a Virtual Hub: an "Access List" page in the section of each Virtual Hub, with
  the packet filter rules (Pass or Discard, IPv4 and IPv6) in the order of the server and a summary
  of each one. Rules are added, edited, cloned (with the first free priority, as in VPN Server
  Manager), enabled, disabled and deleted (with a confirmation), and the form has every field of VPN
  Server Manager: addresses and masks, protocol and ports, TCP state, source and destination user or
  group (`include:`/`exclude:` too), MAC addresses, delay, jitter, packet loss and HTTP redirection.
  Fields that do not apply to the current choice are hidden, values the user did not change are never
  cleared, and the values a rule holds that the server ignores are listed.
- **Every action is one save of the whole list**, because SoftEther only replaces the list: the panel
  reads it again under the lock of the Hub, writes nothing if it changed since the page was opened
  (the IDs are positions, so the rule could be another one), changes only the chosen rule and sends
  the others back as read. An uncertain result is never repeated: the list read again says whether it
  was saved. The audit records `hub_access_saved`, with the action in `detail`.
- **Source IP Address Limit List** of a Virtual Hub, in a second tab: the source addresses VPN clients
  may connect from, with add, edit and delete saved the same way (`hub_ac_saved` in the audit). In the
  regions JP and CN, where the open-source server refuses entries (error 147) and ignores the ones
  already saved, the page explains it.
- The Admin Options of the lists are respected: `no_change_access_list` and
  `no_change_access_control_list` make the tabs read-only for the Virtual Hub Administrator, and
  `max_accesslists` and `i_max_access_lists` turn New and Clone off at the limit; with the rules
  over a limit lowered later, the actions the server would refuse (Enable, Disable, Save, and Delete
  when one deletion is not enough) are off too, with the reason. With
  `no_delay_jitter_packet_loss` or `no_access_list_include_file`, which make the server silently drop
  values from every rule it receives, the panel lists the rules and fields that would lose them and
  asks for confirmation first, and again if another such option is turned on in the meantime.
- The Encryption Algorithm page says that the choice applies to clients connecting with TLS 1.2
  or earlier: with TLS 1.3 the VPN Server picks the cipher and the key exchange (hybrid
  post-quantum ML-KEM) by itself.

## [0.1.3] - 2026-12-09

### Added

- **Virtual Hub sessions**: a "Sessions" page in the section of each Virtual Hub, with three tabs
  (Sessions, MAC table, IP table) and a page for every session. The list shows the sessions
  connected now, with their type (User, Bridge, Monitor, Cascade Connection, SecureNAT, Local
  Bridge, Layer 3 Switch), origin, TCP connections and traffic; the page of a session shows its
  status and its MAC and IP entries. The Virtual Hub Administrator sees them within the limits
  of the Admin Options `no_enum_session` and `no_query_session`.
- **Disconnecting a session**, with a confirmation, for the sessions of users and of Cascade
  Connections arriving from another server. The system sessions (Cascade Connection, SecureNAT,
  Local Bridge, Layer 3 Switch) cannot be disconnected from here and say how they end. The page
  reads the session again afterwards and says whether it is gone, and the audit records
  `hub_session_disconnected`. `no_disconnect_session` switches it off for the Virtual Hub
  Administrator.
- **MAC and IP tables** of a Virtual Hub, with deletion of an entry (`hub_mac_deleted` and
  `hub_ip_deleted` in the audit; `no_delete_mactable` and `no_delete_iptable` switch it off for
  the Virtual Hub Administrator).
- **Keys of the tables that repeat**: the server deletes the first entry with the key it is given,
  and the keys can repeat. On Developer Edition 5.x all IPv4 entries of the IP table have the same
  key; the same MAC address on two VLANs shares a key; and, from the source, the key is a hash of the
  first 8 bytes of the entry on both editions, so on 4.x it can repeat in some cases too (the same
  MAC on two VLANs, IPv6 entries). The panel handles it on any edition and never deletes another
  entry than the one chosen: a MAC entry is deleted only if its key is unique, an IP entry only if
  it is the first of those with its key (the next one becomes the first), and an entry of another
  member of a Cluster only if its key is unique in the whole table (the Cluster Controller asks
  every member to delete the first entry it has with the key). The other buttons are off, with one
  note under the table, and a forced request is refused without calling the server.
- The self-signed certificate of the server can have, besides the common name, the
  organization (O), organizational unit (OU), locality (L), state or province (ST) and
  country (C), more DNS names or IP addresses, and a validity in days (3650 by default), as in
  VPN Server Manager. The confirmation shows the subject, the names and the expiry date.

### Changed

- The common name of a generated certificate is limited to 64 characters, as RFC 5280
  requires; a longer host name (up to 253) goes among the other names.

### Fixed

- A key file with a PUBLIC KEY block, or another block that is not a private key, before
  the private key is accepted, as TLS libraries do, instead of being reported as missing the
  key.

## [0.1.2] - 2026-12-08

### Added

- **SoftEther VPN Stable Edition 4.x**: the panel now works with it, except for what that
  edition lacks (WireGuard, the UDP port list of the protocols, the OpenVPN options, the
  cipher list). The Protocols page hides those controls and says why; the WireGuard,
  OpenVPN options and encryption pages answer that they need SoftEther VPN Developer
  Edition 5.x instead of reporting an unexpected server error. Deleting a Virtual Hub no
  longer says its references are unknown on that edition.

### Fixed

- Saving the OpenVPN and MS-SSTP switches no longer empties the OpenVPN UDP ports of the
  Stable Edition, which keeps them in the same setting.
- When `adminip.txt` cannot be written, the message names the configuration file to check
  and, on Windows, explains where the file goes and how to restart the service.
- **Windows**: the installer now finds SoftEther VPN Server Developer Edition, whose service is
  `SEVPNSERVERDEV` (it looked only for `SEVPNSERVER`, the service of the Stable Edition), so it
  creates `adminip.txt` in its folder and writes `adminip_path`. If both editions are
  installed, the one running is used, or the Developer Edition.

## [0.1.1] - 2026-12-08

### Added

- **Windows**: `softether-webadmin-<version>-setup.exe`, an Inno Setup installer for 64-bit
  Windows 10/11 and Windows Server 2016 or later. It installs, upgrades and uninstalls the
  `softether-webadmin` service (LocalSystem, automatic start, restarted on failure) and
  creates a loopback-only `adminip.txt` in the SoftEther VPN Server folder when the file is
  missing. The Windows version is new: feedback is welcome.
- On Windows the service logs to the Event Log (source `softether-webadmin`; the setup token
  never goes there) and to `%ProgramData%\softether-webadmin\log\softether-webadmin.log`.
- New `log_file` setting, on every system: a log file written in addition to the journal or
  stderr, rotated at 10 MiB with 5 files kept. It is empty by default on Linux.

### Changed

- On Windows, configuration, data and logs live in `%ProgramData%\softether-webadmin` and are
  readable only by SYSTEM and Administrators. Links and junctions in those paths are refused.
- Permission errors name the file and say to run as root or from an elevated prompt.

### Fixed

- A stale setup token file is removed only once the listen address is bound, so a second
  instance started by mistake no longer deletes the token of the running one.

## [0.1.0] - 2026-12-08

First public release: `.deb` and `.rpm` packages for amd64 and arm64.

- Server: dashboard, TCP listeners, SSL certificate, encryption algorithm, protocols
  (OpenVPN, MS-SSTP, WireGuard, L2TP/IPsec, EtherIP/L2TPv3).
- Virtual Hubs with their properties, users (all six authentication types), groups and
  Security Policies; Cascade Connections, Local Bridges and Virtual Layer 3 Switches.
- Virtual Hub Administrator role, limited by the Hub's Admin Options.
- First access with a one-time setup token; pinned server certificate; warning and
  "restrict to loopback" action for `adminip.txt`.
