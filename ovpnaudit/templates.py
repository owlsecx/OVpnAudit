

from __future__ import annotations
from .deps import Dict, Tuple

# ═══════════════════════════════════════════════════════════════
# HARDENED REFERENCE TEMPLATES
# ═══════════════════════════════════════════════════════════════

HARDENED_OPENVPN_SERVER = """# OVpnAudit hardened OpenVPN 2.6 server reference
port 1194
proto udp
dev tun
ca   /etc/openvpn/server/ca.crt
cert /etc/openvpn/server/server.crt
key  /etc/openvpn/server/server.key
dh none
ecdh-curve secp384r1
tls-crypt /etc/openvpn/server/tc.key
crl-verify /etc/openvpn/server/crl.pem
topology subnet
server 10.8.0.0 255.255.255.0
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
auth SHA256
tls-version-min 1.2
tls-cipher TLS-ECDHE-ECDSA-WITH-AES-256-GCM-SHA384:TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384
remote-cert-tls client
allow-compression no
push "redirect-gateway def1 bypass-dhcp"
push "dhcp-option DNS 10.8.0.1"
push "block-outside-dns"
keepalive 10 120
user openvpn
group openvpn
persist-key
persist-tun
script-security 2
status /var/log/openvpn/status.log
verb 3
explicit-exit-notify 1
"""

HARDENED_OPENVPN_CLIENT = """# OVpnAudit hardened OpenVPN 2.6 client reference
client
dev tun
proto udp
remote vpn.example.org 1194
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
verify-x509-name vpn.example.org name
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
auth SHA256
tls-version-min 1.2
allow-compression no
auth-nocache
ca ca.crt
cert client.crt
key client.key
tls-crypt tc.key
verb 3
"""

HARDENED_WIREGUARD = """# OVpnAudit hardened WireGuard server reference (chmod 600, root:root)
[Interface]
Address = 10.66.0.1/24, fd66::1/64
ListenPort = 47111
PrivateKey = <wg genkey>
SaveConfig = false

[Peer]
# laptop-khaled
PublicKey = <peer public key>
PresharedKey = <wg genpsk — unique per peer>
AllowedIPs = 10.66.0.2/32, fd66::2/128
"""

HARDENED_SWANCTL = """# OVpnAudit hardened strongSwan swanctl.conf reference (chmod 600)
connections {
    site-a {
        version = 2
        local_addrs = 198.51.100.1
        remote_addrs = 203.0.113.7
        proposals = aes256gcm16-prfsha384-ecp384, aes256-sha384-curve25519
        dpd_delay = 30s
        rekey_time = 4h
        local {
            auth = pubkey
            certs = gw-a.crt
            id = gw-a.example.org
        }
        remote {
            auth = pubkey
            id = gw-b.example.org
        }
        children {
            net {
                local_ts = 10.1.0.0/16
                remote_ts = 10.2.0.0/16
                esp_proposals = aes256gcm16-ecp384, aes256-sha256-curve25519
                rekey_time = 1h
                start_action = trap
            }
        }
    }
}
"""

HARDENED_IPSEC_CONF = """# OVpnAudit hardened strongSwan ipsec.conf (stroke) reference
config setup
    uniqueids=yes

conn site-a
    keyexchange=ikev2
    aggressive=no
    ike=aes256gcm16-prfsha384-ecp384!
    esp=aes256gcm16-ecp384!
    left=198.51.100.1
    leftsubnet=10.1.0.0/16
    leftcert=gw-a.crt
    leftauth=pubkey
    right=203.0.113.7
    rightsubnet=10.2.0.0/16
    rightauth=pubkey
    dpdaction=restart
    dpddelay=30s
    ikelifetime=24h
    lifetime=1h
    auto=start
"""

TEMPLATES: Dict[str, Tuple[str, str]] = {
    "1": ("OpenVPN server", HARDENED_OPENVPN_SERVER),
    "2": ("OpenVPN client", HARDENED_OPENVPN_CLIENT),
    "3": ("WireGuard server", HARDENED_WIREGUARD),
    "4": ("strongSwan swanctl.conf", HARDENED_SWANCTL),
    "5": ("strongSwan ipsec.conf", HARDENED_IPSEC_CONF),
}
