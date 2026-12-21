<h1 align="center">🦉 OVpnAudit</h1>

<p align="center"><b>VPN Configuration Auditor</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ONetwork-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OVpnAudit is an offline, read-only VPN server configuration auditor for OpenVPN and WireGuard that parses .conf/.ovpn files and server directives with stdlib-only parsers. It evaluates cipher and TLS strength, authentication and certificate settings, key/secret file permissions, and insecure options such as client-to-client or disabled TLS auth. Secrets are masked, findings are mapped to CWE and MITRE ATT&CK, and reports export to TXT, Markdown, JSON, CSV or SARIF.

---

## ✨ Features

- OpenVPN (.conf/.ovpn) and WireGuard (wg .conf) parsers with directive and inline-key awareness
- Cipher/auth strength checks (weak/BF-CBC ciphers, missing tls-crypt/tls-auth, HMAC digest)
- Certificate and key review: CA/cert/key presence, DH params, and masked embedded secrets
- Insecure-option detection (client-to-client, duplicate-cn, no tls-version-min, 0.0.0.0 binds)
- Key/secret file-permission and ownership checks across the config tree
- CWE+ATT&CK mapping, offline --root trees and TXT/MD/JSON/CSV/SARIF export with CI gating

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
```

## 🗂️ Project layout

A Python package (`ovpnaudit/`): `audit`, `cli`, `config`, `constants`, `crypto_vocab`, `demo`, `deps`, `discovery`, `entry_point`, `export`, `finding_model`, `fs_helpers`, `interactive`, `ipsec_checks`, `ipsec_parser`, `masking`, `menu`, `openvpn_checks`, `openvpn_parser`, `render`, `rules`, `save`, `templates`, `ui`, `wireguard`, `x25519`.

## 📦 Part of OwlSec Toolkit

275+ original security and privacy tools — [owlsec.org](https://owlsec.org).

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU GPL-3.0](LICENSE).
