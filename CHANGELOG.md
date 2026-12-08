# Changelog

Notable changes of each release. The section of a version is copied into its GitHub release,
so every tag `vX.Y.Z` needs a `## [X.Y.Z]` section here before it is pushed.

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
