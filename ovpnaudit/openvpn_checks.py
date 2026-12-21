

from __future__ import annotations
from .deps import Any, Dict, List, Path, Tuple, os, re
from .config import CONFIG
from .crypto_vocab import _OVPN_AEAD, _OVPN_WEAK_AUTH, _OVPN_WEAK_CIPHERS, _OVPN_WEAK_TLS_CIPHER
from .fs_helpers import file_meta, resolve_ref
from .openvpn_parser import OVPNConf, _OVPN_SECRET_TAGS, parse_openvpn
from .rules import finding

# ═══════════════════════════════════════════════════════════════
# OPENVPN ANALYZER
# ═══════════════════════════════════════════════════════════════

def _weak_cipher(name: str) -> bool:
    n = name.upper()
    return any(n.startswith(w) or ("-" + w) in n for w in _OVPN_WEAK_CIPHERS) or n in ("DES", "BF", "CAST5")

def analyze_openvpn(path: Path, text: str, meta: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    P = str(path)
    parsed = parse_openvpn(text)
    c = OVPNConf(parsed)
    F: List[Dict[str, Any]] = []
    role = c.role()
    info_d: Dict[str, Any] = {"role": role, "directives": len(parsed["order"]),
                              "inline_blocks": sorted(parsed["inline"])}

    if parsed["unterminated"]:
        F.append(finding("GEN-001", P, 0, "unterminated <" + parsed["unterminated"] + "> block",
                         "Inline block is never closed; OpenVPN will refuse this file.", "low"))

    # ── cipher / data-ciphers ──────────────────────────────────
    cipher = c.arg("cipher")
    data_ciphers: List[str] = []
    for k in ("data-ciphers", "ncp-ciphers"):
        if c.has(k):
            data_ciphers = [x for x in re.split(r"[:,]", c.arg(k)) if x]
    fallback = c.arg("data-ciphers-fallback")
    info_d["cipher"] = cipher or "-"
    info_d["data_ciphers"] = data_ciphers
    if cipher.lower() == "none":
        F.append(finding("OVPN-006", P, c.line("cipher"), "cipher none",
                         "Data channel encryption is disabled."))
    elif cipher and _weak_cipher(cipher):
        F.append(finding("OVPN-001", P, c.line("cipher"), "cipher " + cipher))
    elif cipher and not any(a in cipher.upper() for a in _OVPN_AEAD) and not data_ciphers:
        F.append(finding("OVPN-004", P, c.line("cipher"), "cipher " + cipher))
    if not cipher and not data_ciphers and role in ("server", "client", "p2p"):
        F.append(finding("OVPN-002", P, 0, "no cipher / data-ciphers directive"))
    for dc in data_ciphers + ([fallback] if fallback else []):
        if dc.lower() == "none":
            F.append(finding("OVPN-006", P, c.line("data-ciphers"), "data-ciphers contains none"))
        elif _weak_cipher(dc):
            ln = c.line("data-ciphers-fallback") if dc == fallback else c.line("data-ciphers") or c.line("ncp-ciphers")
            F.append(finding("OVPN-003", P, ln, dc))
    if data_ciphers and not any(any(a in x.upper() for a in _OVPN_AEAD) for x in data_ciphers):
        F.append(finding("OVPN-004", P, c.line("data-ciphers"), ":".join(data_ciphers)))
    if c.has("ncp-disable"):
        F.append(finding("OVPN-030", P, c.line("ncp-disable"), "ncp-disable"))

    # ── auth digest ────────────────────────────────────────────
    auth = c.arg("auth")
    info_d["auth"] = auth or "-"
    if auth.lower() == "none":
        F.append(finding("OVPN-006", P, c.line("auth"), "auth none",
                         "HMAC authentication of packets is disabled."))
    elif auth.upper() in _OVPN_WEAK_AUTH:
        F.append(finding("OVPN-005", P, c.line("auth"), "auth " + auth,
                         severity=_OVPN_WEAK_AUTH[auth.upper()]))
    elif not auth and (not data_ciphers or c.has("tls-auth") or c.has("secret")):
        if role in ("server", "client", "p2p") and not (cipher and any(a in cipher.upper() for a in _OVPN_AEAD)):
            F.append(finding("OVPN-005", P, 0, "auth not set (default SHA1)",
                             "Without 'auth', OpenVPN defaults to SHA1 for HMAC.", "medium"))

    # ── static key mode ────────────────────────────────────────
    if c.has("secret") and not (c.has("tls-server") or c.has("tls-client") or c.has("client") or c.has("server")):
        F.append(finding("OVPN-020", P, c.line("secret"), "secret (static key)"))

    # ── TLS ────────────────────────────────────────────────────
    tls_mode = role in ("server", "client") or c.has("ca") or c.has("tls-client") or c.has("tls-server")
    tvm = c.arg("tls-version-min")
    info_d["tls_version_min"] = tvm or "-"
    if tls_mode:
        if not tvm:
            F.append(finding("OVPN-007", P, 0, "tls-version-min not set"))
        else:
            try:
                if float(tvm) < 1.2:
                    F.append(finding("OVPN-007", P, c.line("tls-version-min"), "tls-version-min " + tvm,
                                     severity="high"))
            except ValueError:
                F.append(finding("OVPN-036", P, c.line("tls-version-min"), "tls-version-min " + tvm))
        tvx = c.arg("tls-version-max")
        if tvx:
            try:
                if float(tvx) < 1.2:
                    F.append(finding("OVPN-036", P, c.line("tls-version-max"), "tls-version-max " + tvx, severity="high"))
                elif float(tvx) < 1.3:
                    F.append(finding("OVPN-036", P, c.line("tls-version-max"), "tls-version-max " + tvx, severity="low"))
            except ValueError:
                pass
        has_hmac = any(c.has(k) for k in ("tls-auth", "tls-crypt", "tls-crypt-v2"))
        info_d["control_channel"] = ("tls-crypt-v2" if c.has("tls-crypt-v2") else "tls-crypt" if c.has("tls-crypt")
                                     else "tls-auth" if c.has("tls-auth") else "none")
        if not has_hmac:
            F.append(finding("OVPN-008", P, 0, "no tls-auth / tls-crypt / tls-crypt-v2"))
        elif c.has("tls-auth") and not c.has("tls-crypt"):
            ta = c.first("tls-auth")[1]
            if not c.has("key-direction") and len(ta) < 2:
                F.append(finding("OVPN-009", P, c.line("tls-auth"), "tls-auth without direction"))
        for n, a in c.all("tls-cipher") + c.all("tls-ciphersuites"):
            val = ":".join(a).upper()
            bad = [w for w in _OVPN_WEAK_TLS_CIPHER if w in val]
            if bad:
                F.append(finding("OVPN-021", P, n, "tls-cipher contains " + ",".join(sorted(set(bad)))))

    # ── compression (VORACLE) ──────────────────────────────────
    for k in ("comp-lzo", "compress"):
        for n, a in c.all(k):
            v = (a[0].lower() if a else "")
            if k == "comp-lzo" and v == "no":
                F.append(finding("OVPN-010", P, n, "comp-lzo no",
                                 "comp-lzo is deprecated; even 'no' keeps framing that peers may use to enable compression.",
                                 severity="low"))
            elif k == "compress" and v in ("stub", "stub-v2", "migrate"):
                F.append(finding("OVPN-010", P, n, "compress " + v,
                                 "Compression framing is negotiated but disabled; prefer 'allow-compression no'.",
                                 severity="low"))
            else:
                F.append(finding("OVPN-010", P, n, (k + " " + " ".join(a)).strip()))
    for n, p in c.pushes():
        if re.match(r"^(comp-lzo|compress)\b", p) and not re.match(r"^(comp-lzo no|compress stub)", p):
            F.append(finding("OVPN-010", P, n, 'push "' + p + '"', "Server pushes compression to every client."))
    if c.arg("allow-compression").lower() in ("yes", "asym"):
        F.append(finding("OVPN-010", P, c.line("allow-compression"),
                         "allow-compression " + c.arg("allow-compression"), severity="medium"))

    # ── server-side policy ─────────────────────────────────────
    if role == "server":
        if c.has("client-to-client"):
            F.append(finding("OVPN-011", P, c.line("client-to-client"), "client-to-client"))
        if c.has("duplicate-cn"):
            F.append(finding("OVPN-012", P, c.line("duplicate-cn"), "duplicate-cn"))
        if not c.has("user") or not c.has("group"):
            if os.name != "nt" and not c.arg("dev-node"):
                F.append(finding("OVPN-014", P, 0, "user/group not set"))
        if not c.has("crl-verify") and c.has("ca"):
            F.append(finding("OVPN-031", P, 0, "no crl-verify"))
        dh = c.arg("dh")
        if dh and dh.lower() != "none":
            m = re.search(r"(\d{3,4})", Path(dh).name)
            if m and int(m.group(1)) < 2048:
                F.append(finding("OVPN-023", P, c.line("dh"), "dh " + dh))
        if c.has("verify-client-cert") and c.arg("verify-client-cert").lower() in ("none", "optional"):
            F.append(finding("OVPN-035", P, c.line("verify-client-cert"),
                             "verify-client-cert " + c.arg("verify-client-cert")))
        if c.has("client-cert-not-required"):
            F.append(finding("OVPN-035", P, c.line("client-cert-not-required"), "client-cert-not-required"))
        auv = c.first("auth-user-pass-verify")[1]
        if auv and (len(auv) < 2 or auv[-1].lower() == "via-env"):
            F.append(finding("OVPN-024", P, c.line("auth-user-pass-verify"), "auth-user-pass-verify " + " ".join(auv)))
        pushes = " | ".join(p for _, p in c.pushes())
        if "redirect-gateway" in pushes and "dhcp-option dns" not in pushes.lower():
            F.append(finding("OVPN-027", P, c.line("push"), "redirect-gateway pushed without DNS"))
        if c.arg("port", 0, "1194") == "1194":
            F.append(finding("OVPN-033", P, c.line("port"), "port " + c.arg("port", 0, "1194 (default)")))
    for k in ("user", "group"):
        if c.arg(k).lower() in ("nobody", "nogroup"):
            F.append(finding("OVPN-015", P, c.line(k), k + " " + c.arg(k)))

    # ── script-security ────────────────────────────────────────
    ss = c.arg("script-security")
    if ss:
        try:
            if int(ss) >= 3:
                F.append(finding("OVPN-013", P, c.line("script-security"), "script-security " + ss))
        except ValueError:
            pass
        hooks = [k for k in ("up", "down", "client-connect", "client-disconnect", "learn-address",
                             "tls-verify", "auth-user-pass-verify", "route-up", "ipchange") if c.has(k)]
        info_d["script_hooks"] = hooks

    # ── client-side policy ─────────────────────────────────────
    if role == "client" and not c.has("secret"):
        if not c.has("remote-cert-tls") and not c.has("verify-x509-name") and not c.has("peer-fingerprint"):
            if c.has("ns-cert-type"):
                F.append(finding("OVPN-029", P, c.line("ns-cert-type"), "ns-cert-type " + c.arg("ns-cert-type")))
            else:
                F.append(finding("OVPN-017", P, 0, "no remote-cert-tls server"))
        elif c.has("remote-cert-tls") and c.arg("remote-cert-tls").lower() != "server":
            F.append(finding("OVPN-017", P, c.line("remote-cert-tls"),
                             "remote-cert-tls " + c.arg("remote-cert-tls")))
        if c.has("ns-cert-type") and c.has("remote-cert-tls"):
            F.append(finding("OVPN-029", P, c.line("ns-cert-type"), "ns-cert-type alongside remote-cert-tls"))
        if not c.has("verify-x509-name") and not c.has("peer-fingerprint"):
            F.append(finding("OVPN-016", P, 0, "no verify-x509-name"))
        if c.has("auth-user-pass") and not c.has("auth-nocache"):
            F.append(finding("OVPN-028", P, c.line("auth-user-pass"), "auth-user-pass without auth-nocache"))

    # ── credential files ───────────────────────────────────────
    for k in ("auth-user-pass", "askpass"):
        a = c.first(k)[1]
        if a and k not in parsed["inline"]:
            F.append(finding("OVPN-032", P, c.line(k), k + " " + a[0]))
            _check_ref_perm(path, a[0], F, P, c.line(k))
    if "auth-user-pass" in parsed["inline"]:
        F.append(finding("OVPN-032", P, parsed["inline"]["auth-user-pass"][0], "<auth-user-pass> inline",
                         "Username and password are embedded in the profile."))

    # ── management interface ───────────────────────────────────
    mg = c.first("management")[1]
    if mg:
        host = mg[0]
        pwfile = mg[2] if len(mg) > 2 else ""
        if host not in ("127.0.0.1", "localhost", "::1") and not host.startswith("/"):
            F.append(finding("OVPN-025", P, c.line("management"), "management " + " ".join(mg)))
        elif not pwfile and not host.startswith("/"):
            F.append(finding("OVPN-025", P, c.line("management"), "management " + " ".join(mg),
                             "Local management port without password: any local user can control the daemon.",
                             severity="medium"))

    # ── misc ───────────────────────────────────────────────────
    if c.arg("reneg-sec") == "0":
        F.append(finding("OVPN-022", P, c.line("reneg-sec"), "reneg-sec 0"))
    try:
        if int(c.arg("verb", 0, "0")) >= 6:
            F.append(finding("OVPN-026", P, c.line("verb"), "verb " + c.arg("verb")))
    except ValueError:
        pass
    for k in ("log", "log-append", "status", "ifconfig-pool-persist", "writepid"):
        v = c.arg(k)
        if v and re.match(r"^/(tmp|var/tmp|dev/shm)/", v):
            F.append(finding("OVPN-034", P, c.line(k), k + " " + v))

    # ── inline secrets & permissions ───────────────────────────
    secret_blocks = [t for t in parsed["inline"] if t in _OVPN_SECRET_TAGS]
    if secret_blocks:
        ln = min(parsed["inline"][t][0] for t in secret_blocks)
        F.append(finding("OVPN-018", P, ln, "inline <" + ">, <".join(sorted(secret_blocks)) + "> (masked)"))
    if CONFIG.get("check_perms", True) and meta.get("exists"):
        if secret_blocks and meta.get("world_readable"):
            F.append(finding("OVPN-019", P, 0, "mode " + meta["mode"] + " with inline " + ",".join(secret_blocks)))
        elif secret_blocks and meta.get("group_readable"):
            F.append(finding("OVPN-019", P, 0, "mode " + meta["mode"] + " (group-readable)",
                             "Group members can read inline secrets.", "medium"))
        if meta.get("world_writable"):
            F.append(finding("OVPN-019", P, 0, "mode " + meta["mode"] + " (world-writable)",
                             "Any user can inject 'up' scripts or replace keys.", "critical"))
    for k in ("key", "secret", "tls-auth", "tls-crypt", "tls-crypt-v2", "pkcs12"):
        if k in parsed["inline"]:
            continue
        a = c.first(k)[1]
        if a and a[0] not in ("[inline]",):
            _check_ref_perm(path, a[0], F, P, c.line(k))
    return F, info_d

def _check_ref_perm(conf: Path, ref: str, F: List[Dict[str, Any]], P: str, line: int) -> None:
    if not CONFIG.get("check_perms", True):
        return
    rp = resolve_ref(conf, ref)
    m = file_meta(rp)
    if not m.get("exists"):
        return
    if m.get("world_readable"):
        F.append(finding("GEN-003", P, line, str(rp) + " mode " + m["mode"]))
    elif m.get("group_readable") and m.get("gid", 0) != 0:
        F.append(finding("GEN-002", P, line, str(rp) + " mode " + m["mode"]))
