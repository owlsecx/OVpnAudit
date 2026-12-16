# 🦉 OVpnAudit

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0c10?style=flat-square"/>
  <img src="https://img.shields.io/badge/Category-ONetwork-blue?style=flat-square"/>
  <img src="https://img.shields.io/badge/License-Source_by_2027-red?style=flat-square"/>
  <img src="https://img.shields.io/badge/Part%20of-OwlSec%20Toolkit-7b5ea7?style=flat-square"/>
  <img src="https://img.shields.io/badge/Version-1.0-cyan?style=flat-square"/>
</p>

> **OVpnAudit** — VPN Configuration Auditor

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

---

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
- **No Python installation needed** — runs as a standalone executable

---

## 🚀 Usage

```bash
./OVpnAudit --scan
./OVpnAudit --scan --root /mnt/image
./OVpnAudit --openvpn /etc/openvpn/server.conf
./OVpnAudit --wireguard /etc/wireguard/wg0.conf --min-severity medium
./OVpnAudit --ipsec /etc/ipsec.conf --ipsec /etc/ipsec.secrets
./OVpnAudit client.ovpn wg1.conf
./OVpnAudit --scan --sarif out.sarif --fail-on high
./OVpnAudit --list-rules --format md
./OVpnAudit --demo
./OVpnAudit --help
```

---

## 📦 Part of OwlSec Toolkit

This tool is part of the **OwlSec** suite — a collection of 275+ security and privacy tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Owlsec LLC. All rights reserved — source will be published by 1 January 2027.

*Tools are distributed as pre-built executables until their source is published, by 1 January 2027 at the latest.*

---

## 🔍 Verification & Transparency

This tool is a pre-built executable until its source is published. These files let you see exactly what is inside it,
without the source:

- [`SBOM.cdx.json`](SBOM.cdx.json) — CycloneDX inventory: SHA-256 of this
  binary, bundled CPython version, and every bundled library with its exact
  version and license. Feed it to Grype, Trivy or Dependency-Track to audit
  our dependencies for CVEs yourself.
- [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md) — the full license text
  of every third-party component, extracted from this binary.

**No telemetry, no analytics, no licence check-in.** This tool does not phone
home. Verify that claim yourself:

```bash
sudo strace -f -e trace=network ./OVpnAudit --help   # watch every network call
firejail --net=none ./OVpnAudit --help               # deny the network entirely
```

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)
