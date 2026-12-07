# Texts taken from SoftEther VPN

Most of the interface texts are original. Some are SoftEther's own wording, kept
as SoftEther writes it so that the interface matches the server's manager:

- the names and explanations of the security policies (the `policy.<Name>`
  and `policy.<Name>_help` keys), and the SoftEther terms used as labels,
  such as Half Duplex Mode, VoIP / QoS Function and SSL Certificate;
- `en.json`: taken from `src/bin/hamcore/strtable_en.stb` of SoftEther VPN 5.2.5189;
- `it.json`: taken from `src/bin/hamcore/strtable_it.stb` of the Italian
  translation proposed upstream (SoftEtherVPN/SoftEtherVPN#2328, commit c92158d).

One exception to the Italian texts above: the explanations of the thirteen security
policies that the Security Policy of users and groups adds (`policy.<Name>_help` in
`it.json` for Access, NoBridge, NoRouting, NoRoutingV6, MonitorPort, MaxConnection,
TimeOut, FixPassword, MultiLogins, NoQoS, NoSavePassword, AutoDisconnect and
NoIPv6DefaultRouterInRAWhenIPv6) are not taken from the upstream Italian table: they
are this project's own Italian translation of SoftEther's English texts. Their names and
the English texts are SoftEther's.

SoftEther VPN is licensed under the Apache License 2.0, Copyright (c) 2014-2023
SoftEther VPN Project. These texts keep that licence. See also
`../softether-errors/SOURCE.md`.
