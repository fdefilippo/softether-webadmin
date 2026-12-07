# SoftEther error messages

`en.json` and `it.json` map each SoftEther error code to the message SoftEther
shows for it. They are the `ERR_<code>` entries of SoftEther VPN's string tables,
with `\r\n` turned into spaces:

- `en.json`: `src/bin/hamcore/strtable_en.stb` of SoftEther VPN 5.2.5189;
- `it.json`: `src/bin/hamcore/strtable_it.stb` of the Italian translation proposed
  upstream (SoftEtherVPN/SoftEtherVPN#2328, commit c92158d).

In `it.json` the names of SoftEther objects stay in English, as in the rest of the
Italian interface (project terminology rule): "Virtual Hub" for "Hub virtuale",
"Virtual Layer 3 Switch" for "switch virtuale di livello 3", "interfaccia del Virtual
Layer 3 Switch" for "interfaccia virtuale di livello 3", with the articles adjusted.
The rest of the upstream wording is unchanged.

SoftEther VPN is licensed under the Apache License 2.0.
