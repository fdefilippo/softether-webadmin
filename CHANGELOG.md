# Changelog

Notable changes of each release. The section of a version is copied into its GitHub release,
so every tag `vX.Y.Z` needs a `## [X.Y.Z]` section here before it is pushed.

## [Unreleased]

## [0.9.1] - 2026-12-18

Internet services of the server, and a fix to the Backup page of 0.9.0.

### Added

- **Internet services page: Dynamic DNS, VPN Azure, NAT traversal, keep-alive, VPN over ICMP/DNS.**
  A new "Internet services" page in the Server menu (server administrator only, between Protocols and
  Log) has four tabs. **Overview** lists the services that contact servers on the Internet now
  (Dynamic DNS, VPN Azure, NAT Traversal, Keep Alive with its host; NAT Traversal shows as "unknown
  state" when the configuration cannot be read) and has the two switches that no RPC call changes,
  Dynamic DNS and NAT Traversal. The panel changes only those lines of `vpn_server.config`
  (`DDnsClient/Disabled`, `ServerConfiguration/DisableNatTraversal`, every other byte of the file is
  left as it is) and restarts the server with one `SetConfig`, for both switches together. Like the
  restore of the Backup page, it needs the current configuration downloaded in the same session
  (the `ConfigRevision` is compared again just before sending), asks for a confirmation that says all
  VPN sessions and Cascade Connections drop, waits up to 30 seconds for the server and checks the
  result: `done`, `unchanged`, `not_applied`, `unverified` or `failed`. If the restarted server no longer takes the password of the session, the outcome is recorded as it is known and the session ends (log in again). Every write that restarts the
  server (a change here, or a restore) makes all sessions forget their downloaded copy, so the next
  change needs a new download. Switching Dynamic DNS off loses, as SoftEther does, the hostname, the
  proxy and the switch of VPN Azure, which stays off when Dynamic DNS is switched on again: the
  confirmation says so. **DDNS** shows the status (hostname, FQDN, IPv4 and IPv6, last errors),
  changes the hostname (at most 31 characters; one call to the real service that may take about 150
  seconds and is never repeated: a reverse proxy in front of the panel with a shorter timeout can
  cut the page, and the change may still happen) and sets the proxy (direct, HTTP or SOCKS; the
  password never comes back, and the custom HTTP header of 5.x is kept as it is). On Stable Edition
  4.x the proxy is set with the 4.x spelling of the same calls (`GetDDnsInternetSettng` and
  `SetDDnsInternetSettng`), which has no custom HTTP header: the panel keeps nothing for it. A save of
  the proxy never waits for a hostname change in progress (which may take about 150 seconds): it
  answers 409, "Another Dynamic DNS change (hostname or proxy) is in progress: try again in a
  moment", and so does a second proxy save made at the same time. Confirming a hostname the server
  already has (a second click, a second administrator) makes no call and no audit event and answers
  "Hostname changed". **VPN Azure** switches it on and off (it needs Dynamic DNS and a Standalone
  Server) and shows `<hostname>.vpnazure.net`.
  **Keep-alive and ICMP/DNS** sets Keep Alive (host, port, TCP or UDP, interval from 5 to 600 s,
  checked before the call; SoftEther refuses an empty host or a bad port with 38 only when Keep Alive
  is on, and always moves the interval into its limits, 5 to 600, in silence) and VPN over ICMP
  and VPN over DNS (the server may refuse them with 140, without privileges, or 141, with UDP port 53
  busy, and the page says why). Tried on a real Developer Edition 5.2.5189 and Stable Edition 4.42;
  a hostname change against the real Dynamic DNS service is not tried (it would register a name).
  Audit events: `internet_services_set`, `ddns_hostname_set`, `ddns_proxy_set`, `azure_set`,
  `keep_set` and `special_listener_set`, never with the file or a password.

### Fixed

- **Backup: a download that finished after a restart no longer leaves a mark.** The mark that says a
  session downloaded the current configuration is now published only if no restart of the server
  (a restore, or a change of the Internet services) happened while the file was being sent; before,
  a download that outlived the restart could have a stale copy accepted at the next confirmation.

## [0.9.0] - 2026-12-17

The version jumps from 0.1.8 to 0.9.0: the panel now covers most of what Server Manager
does on a single server, and the next steps lead to 1.0.

### Added

- **Configuration backup and restore.** A new Backup page in the Server menu (server administrator
  only) saves the configuration of the VPN Server to a file and restores it from a file. **Download**
  sends the configuration the server is running with now (`GetConfig`) as
  `vpn_server_<host>_<YYYYMMDD-hhmmss>Z_<12 hex>.config`, with the time in UTC and the 12 hex
  digits of the fingerprint: the file starts with the UTF-8 BOM and a line
  `# softether-webadmin backup sha256=<fingerprint>`, then the configuration exactly as the server
  gave it. The file is plain text with the private key and the password hashes, and the page says
  to keep it where only administrators can read it. **Restore** takes two steps. The upload (up to
  8 MiB, never written to disk) is checked and compared with the current configuration, and nothing
  is sent to the server: a file with null bytes, one that is not a text configuration, one that is
  not a VPN Server one (a VPN Bridge or VPN Client file), one with an empty administrator
  password, one that drops the listener the panel reaches the server on, one that turns off the
  JSON-RPC API or both TLS versions, and one without a usable pair of server certificate and
  private key are refused, each with its reason. A file that passes becomes the restore awaiting
  confirmation of the session (one per session, kept in memory for 10 minutes) and the page shows
  what would change: the Virtual Hubs added and removed, the listening ports, whether the
  administrator password changes, the server certificate (with its SHA-256) and the cluster role.
  The page also says whether the file is intact, altered since the panel downloaded it (the
  fingerprint no longer fits) or not verifiable (it has no fingerprint); an altered or not
  verifiable file needs a second box to be ticked. To confirm, the current configuration must have
  been downloaded after the upload, in the same session, and must not have changed since (the
  `ConfigRevision` is compared again just before sending, and the checks and the summary are
  judged again against the configuration read then), and the box that says the server will
  restart and all VPN sessions will drop must be ticked. The panel then sends the file with
  `SetConfig`, waits up to 30 seconds for the server to come back (a new start time: the old server
  still answers for a moment), trusts the certificate of the file, and checks that the Virtual Hubs
  and the certificate are those of the file, which ends as `verified`, `different`, `unverified`
  (it did not come back in time, or it no longer takes the password of the session) or `failed`
  (the server refused the file: nothing changed, and the restore stays pending). The other
  sessions of the panel are closed; the session of the administrator who restored stays open if the
  password still works, and otherwise ends at the login page with a notice. Restoring replaces the
  whole configuration. It was tried on a real Developer Edition 5.2.5189 and a Stable Edition 4.42,
  which restart in about 2 to 4 seconds. Encrypting the file and scheduled backups are still to
  come. Each download, refused upload and restore leaves an audit event (`config_downloaded`,
  `config_restore_refused` with the reasons, `config_restored` with the outcome), never with the
  content of the file.

- **Log files and syslog.** A new Log page in the Server menu (server administrator) has two tabs.
  **Log files** lists the log files the VPN Server keeps (the server log, and the security log and
  packet log of every Virtual Hub), as the "Log File List" window of Server Manager does: file name,
  size and date of the last update (UTC), the most recently updated first, with a search over the
  name and a **Download** link. A download sends the whole file, up to the size the list showed, in
  pieces of 640 KiB read one at a time, so a file of hundreds of megabytes is never held in memory
  and the other pages keep working meanwhile. A file that grows during the download is cut at the
  size listed; a download that fails after it began (the file deleted by the server's rotation, the
  connection to the server lost) is aborted, so the browser reports it as failed instead of saving
  a truncated file as complete. A file of 4 GiB or more, whose size SoftEther cannot tell, is listed
  as such and is not downloaded. SoftEther does not list log files on the controller of a cluster,
  and the page says so. **Syslog** sets what the VPN Server sends to a syslog server (nothing, the
  server log, that and the security logs of the Hubs, or all of them with the packet logs), with
  the host name and the port (a port of 0 is shown as 514, as Server Manager does). With anything
  but "nothing" the host and the port are required, because the server would otherwise switch syslog
  off without a word; the name is resolved by the VPN Server, which does not complain about a name
  that does not resolve. After a save the setting is read back, and the page says when the server did
  not apply it or when it could not be verified; an uncertain outcome is never repeated and reports
  what the server sends now. An installation with syslog disabled for its region (error 147) and a
  server without the function say so. The keep-alive of Server Manager's window is still to come.
- **Log files of a Virtual Hub.** A new Log files entry in the Virtual Hub menu (server
  administrator and Virtual Hub Administrator) lists and downloads only the files of that Hub (its
  security log and packet log), in the same way. With the Admin Option `no_read_log_file` the
  Virtual Hub Administrator gets a page that names the option instead of the list, and a download
  asked for by hand is refused. Each download leaves an audit event (`logfile_downloaded`, with the
  file path, never its content) and each syslog save one (`syslog_set`, with the type, host and
  port).

## [0.1.8] - 2026-12-15

### Added

- **Search field for a choice among many names.** Where a form chooses a user, a group or a Virtual
  Hub (New client of WireGuard and its import, Members of a group, the group of a user, the group
  filter of the users, the Hub of a Local Bridge, a Cascade Connection, EtherIP, an interface of a
  Virtual Layer 3 Switch, the default Hub of L2TP), up to 20 names stay a menu; with more, the menu
  becomes a text field: after 3 characters it shows the names that hold them (up to 20, those that
  begin with them first) and the arrows, Enter and Escape choose from the list. The search runs in
  the panel on the lists SoftEther gives; a Virtual Hub Administrator searches only their own Hub.
  Without JavaScript the field is plain text, checked by the server as the menu was.
- **Trusted CAs of a Virtual Hub.** A new Certificates page in the Virtual Hub menu (for the server
  administrator and the Virtual Hub Administrator) lists the CAs the Hub trusts, with subject,
  issuer and expiry, and shows each one with its serial number, validity and SHA-256 and SHA-1
  fingerprints, and a PEM download. **Add** takes a PEM file (a chain, or several certificates) or
  a DER file; private keys in the file are ignored, never shown or logged; a certificate already in
  the list is reported as already present, one that is not a CA is added with a warning (it is
  trusted only for itself), and one that the Hub did not take (the limit is 4096) is reported as not
  added. **Delete** asks for confirmation and checks the fingerprint shown: if the list changed in
  the meantime nothing is deleted. With the Admin Option `no_change_cert_list` the Virtual Hub
  Administrator sees the list but cannot add or delete. The Signed Certificate user and the
  server-certificate check of a Cascade Connection now link to the page instead of pointing to
  another tool.
- **Revoked certificate list of a Virtual Hub.** A second tab, Revoked certificates, on the
  Certificates page (for the server administrator and the Virtual Hub Administrator) lists the
  entries of the Hub's list as the server describes them. An entry has up to nine optional fields
  (CN, O, OU, C, ST, L, serial number, MD5 and SHA-1); a certificate that matches every field of an
  entry is refused when a user signs in with a certificate. **Add** and **Edit** take the fields as
  Server Manager does, with a box for each, and check them before writing (a checked field cannot
  be empty, hexadecimal values must be whole bytes, MD5 is 16 bytes and SHA-1 20). **Load from
  certificate** fills the fields from the first certificate of a PEM or DER file and writes
  nothing; private keys in the file are ignored, never shown or logged. An entry with no field
  refuses every certificate, so it is saved only after a confirmation. **Delete** asks for
  confirmation. SoftEther knows an entry by a key that is the same for all entries without a serial
  number (Server Manager has the same limit and acts on the first of them), so only the first row
  of a key has Edit and Delete, with a note for the others. Every write checks that the key still
  has the entry shown, and its outcome is read by counting the rows of the list equal to the entry
  before and after, so that a list at its limit of 4096 entries (where the server adds nothing and
  reports no error) is told as not added. With the Admin Option `no_change_crl_list` the Virtual Hub
  Administrator sees the list but cannot add, edit or delete. Each write leaves an audit event
  (`crl_added`, `crl_changed`, `crl_deleted`). The User Certificate and Signed Certificate user
  pages link to the tab.
- **RADIUS server of a Virtual Hub.** A fifth tab, RADIUS server, in the Properties of a Hub (for
  the server administrator and the Virtual Hub Administrator) sets the server the Hub asks to check
  the users with RADIUS authentication, as the "Authentication Server Setting" window of Server
  Manager does: a box to use it, the host (one or more names separated by `,` or `;`, kept as
  typed), the port (1812 is proposed), the shared secret with its confirmation, and the interval of
  the retries (1000 to 15000 ms). The fields are checked before writing, with the limits of the
  server. The secret is write-only: it is never shown, logged or audited; with its fields left
  empty the current secret is sent again, and an empty secret needs an explicit "Empty secret" box.
  Removing the server asks for confirmation, because it stops the RADIUS users at once. After a save
  the settings are read back, and the page says when the server did not apply them or when they
  could not be verified. An uncertain outcome is never repeated and reports the host and port the
  Hub has now. No Admin Option guards the setting, so the Virtual Hub Administrator reads and
  writes it too. On a Cluster Member the tab shows the same page as the rest of the Hub section,
  because the server refuses the Hub first (error 46); an installation with the enterprise functions
  limited (error 147) gets a page that says so. Each write leaves an audit event (`hub_radius_set`,
  with the host and port, or `off`, never the secret). The RADIUS user pages link to the tab
  instead of pointing to another tool.
- **Log settings of a Virtual Hub.** A sixth tab, Log, in the Properties of a Hub (for the server
  administrator and the Virtual Hub Administrator) sets what the Hub saves in its security log and
  its packet log, as the "Log Save Settings" window of Server Manager does: a box and a rotation
  cycle (none, second, minute, hour, day, month) for each log, and for each of the 8 packet types
  (TCP connection, TCP packet, DHCP, UDP, ICMP, IP, ARP, Ethernet) whether to save nothing, the
  header only, or headers and payloads. A new Hub has both logs on, daily rotation, and only the
  headers of TCP connections and DHCP packets. The fields of a log that is switched off stay
  editable and are saved anyway, as in Server Manager. The tab shows Server Manager's warning about
  the load of the packet log, and a note that "headers and payloads" saves the whole content of the
  packets, passwords sent in clear included. A value the server sends outside the expected ones is
  shown as such, and a save asks to choose one: nothing is changed silently. With the Admin Option
  `no_change_log_config` the Virtual Hub Administrator sees the settings read-only, with the reason,
  and a save is refused; with `no_change_log_switch_type` the rotation menus are read-only and the
  panel sends the current cycles, because the server would otherwise apply the cycles sent to the
  open log files while keeping the old ones in its configuration. After a save the settings are read
  back, and the page says when the server did not apply them or when they could not be verified; an
  uncertain outcome is never repeated and reports the settings the Hub has now. On a Cluster Member
  the tab shows the same page as the rest of the Hub section. Each write leaves an audit event
  (`hub_log_set`, with each log on or off and its cycle, like `sec=on/day pkt=off/day`). The list
  and the download of the log files are still to come.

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
