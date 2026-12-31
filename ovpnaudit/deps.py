

#!/usr/bin/env python3
# ============================================================
#           OVpnAudit — VPN Configuration Auditor
#     OpenVPN | WireGuard | strongSwan | libreswan | IKE
#    Offline | Read-only | CWE / MITRE | SARIF | Hardening
#
#   Author  : khaled.s.haddad
#   Website : owlsec.org
#   Version : 1.0  — Professional Edition
#   License : GPL-3.0
#   Python  : 3.8+
#
#   Changelog v1.0
#   ─────────────────────────────────────────────────────────
#   [NEW]  OpenVPN server/client parser (.conf / .ovpn) with
#          inline-block (<ca>/<key>/<tls-crypt>) awareness
#   [NEW]  OpenVPN checks — cipher / data-ciphers / auth digest,
#          tls-version-min, tls-auth / tls-crypt, VORACLE
#          compression, client-to-client, duplicate-cn,
#          script-security 3, privilege drop, verify-x509-name,
#          remote-cert-tls, static keys, management socket ...
#   [NEW]  WireGuard parser — AllowedIPs on servers, missing
#          PresharedKey, key file permissions, PostUp/PostDown
#          shell hooks, duplicate / self public keys, overlaps
#   [NEW]  Pure-python X25519 — derives WireGuard public keys
#          from private keys to catch key reuse across files
#   [NEW]  strongSwan ipsec.conf / swanctl.conf + libreswan —
#          IKEv1 aggressive mode, 3DES / MD5 / modp1024
#          proposals, PFS, PSK strength, ipsec.secrets perms
#   [NEW]  Rule catalogue with CWE + MITRE ATT&CK mapping,
#          severity and remediation for every finding
#   [NEW]  Secret masking — inline keys / PSKs never printed
#   [NEW]  Filesystem sweep (--root) of /etc/openvpn,
#          /etc/wireguard, /etc/ipsec*, /etc/swanctl, ...
#   [NEW]  Weighted 0–100 score and A+…F grade per file
#   [NEW]  Export TXT / Markdown / JSON / CSV / SARIF 2.1.0
#   [NEW]  Built-in --demo self-test (weak vs. hardened set)
#   [NEW]  Full CLI mode with --min-severity / --fail-on gates
# ============================================================

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import io
import ipaddress
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
