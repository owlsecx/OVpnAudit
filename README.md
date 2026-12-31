<h1 align="center">🦉 OVpnAudit</h1>

<p align="center"><b>VPN Configuration Auditor</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ONetwork-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OVpnAudit/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OVpnAudit is an offline, read-only VPN server configuration auditor for OpenVPN and WireGuard that parses .conf/.ovpn files and server directives with stdlib-only parsers. It evaluates cipher and TLS strength, authentication and certificate settings, key/secret file permissions, and insecure options such as client-to-client or disabled TLS auth. Secrets are masked, findings are mapped to CWE and MITRE ATT&CK, and reports export to HTML, TXT, Markdown, JSON, CSV or SARIF.

---

## ✨ Features

- OpenVPN (.conf/.ovpn) and WireGuard (wg .conf) parsers with directive and inline-key awareness
- Cipher/auth strength checks (weak/BF-CBC ciphers, missing tls-crypt/tls-auth, HMAC digest)
- Certificate and key review: CA/cert/key presence, DH params, and masked embedded secrets
- Insecure-option detection (client-to-client, duplicate-cn, no tls-version-min, 0.0.0.0 binds)
- Key/secret file-permission and ownership checks across the config tree
- CWE+ATT&CK mapping, offline --root trees and HTML/TXT/MD/JSON/CSV/SARIF export with CI gating
- **Accepted findings** — a JSON list with reason and end date keeps known exceptions out of the score
- **Comparison** — what is new and what was resolved since an earlier report
- **No false A** — a file without any VPN setting is refused instead of graded

---

## ⚙️ Requirements

- **Linux**
- **Python 3.8+**, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OVpnAudit.git
cd OVpnAudit
pip install .          # installs the `OVpnAudit` command
# or run it without installing:
python3 -m ovpnaudit
```

## 🚀 Usage

```bash
OVpnAudit --scan
OVpnAudit --scan --root /mnt/image
OVpnAudit --openvpn /etc/openvpn/server.conf
OVpnAudit --wireguard /etc/wireguard/wg0.conf --min-severity medium
OVpnAudit --ipsec /etc/ipsec.conf --ipsec /etc/ipsec.secrets
OVpnAudit client.ovpn wg1.conf
OVpnAudit --scan --sarif out.sarif --fail-on high
OVpnAudit --list-rules --format md
OVpnAudit --demo
OVpnAudit --help

# without installing:
python3 -m ovpnaudit --help
OVpnAudit --scan --root ./image -o report.html            # the file name decides the format
OVpnAudit --scan --root ./image --accept accepted.json    # known exceptions, see below
OVpnAudit --scan --root ./image --baseline old.json       # new and resolved findings
OVpnAudit --compare old.json new.json -o diff.html # two saved reports
```

Exit codes: `0` done, `1` error or a file that is not a VPN configuration, `2` the
`--fail-on` level was reached (with a comparison: by a new finding), `3` the self-test failed.

### Accepted findings

```json
[
  {"rule": "OVPN-001", "where": "*", "reason": "decided by the team", "expires": "2027-06-30"}
]
```

`where` is compared with the file, `file:line`, the target and the evidence of a finding and may
use `*` and `?`; `expires` is optional. Accepted findings leave the score but stay listed.

## 🗂️ Project layout

A Python package (`ovpnaudit/`): `audit`, `cli`, `config`, `constants`, `crypto_vocab`, `demo`, `deps`, `discovery`, `entry_point`, `export`, `finding_model`, `fs_helpers`, `interactive`, `ipsec_checks`, `ipsec_parser`, `masking`, `menu`, `openvpn_checks`, `openvpn_parser`, `render`, `rules`, `save`, `templates`, `ui`, `wireguard`, `accepted`, `compare`, `html_report`, `htmlkit`, `interrupt`, `recognise`, `view`, `x25519`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OVpnAudit/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
