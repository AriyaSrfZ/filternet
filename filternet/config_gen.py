import base64
import ipaddress
import json
import secrets
from urllib.parse import quote
from .crypto_pure import (
    generate_password,
    generate_reality_keypair,
    generate_short_id,
    generate_ss2022_psk,
    generate_uuid,
    generate_wireguard_keypair,
    generate_wireguard_psk,
)
from .vps_audit import CLEAN_SNI_CANDIDATES, IRAN_FILTERING_PROFILES

PROTOCOL_ORDER = (
    "vless-reality-vision",
    "vless-reality-xhttp",
    "vless-reality-grpc",
    "vless-ws-cdn",
    "vless-xhttp-cdn",
    "vmess-ws",
    "trojan-tls",
    "ss2022",
    "hysteria2",
    "tuic",
    "wireguard",
)

PROTOCOL_SPECS = {
    "vless-reality-vision": {"engine": "xray", "transport": "tcp", "default_port": 443, "label": "VLESS Reality Vision"},
    "vless-reality-xhttp": {"engine": "xray", "transport": "tcp", "default_port": 8443, "label": "VLESS Reality XHTTP"},
    "vless-reality-grpc": {"engine": "xray", "transport": "tcp", "default_port": 2053, "label": "VLESS Reality gRPC"},
    "vless-ws-cdn": {"engine": "xray", "transport": "tcp", "default_port": 2083, "label": "VLESS WebSocket CDN"},
    "vless-xhttp-cdn": {"engine": "xray", "transport": "tcp", "default_port": 2087, "label": "VLESS XHTTP CDN"},
    "vmess-ws": {"engine": "xray", "transport": "tcp", "default_port": 2082, "label": "VMess WebSocket"},
    "trojan-tls": {"engine": "xray", "transport": "tcp", "default_port": 2096, "label": "Trojan TLS"},
    "ss2022": {"engine": "xray", "transport": "tcp", "default_port": 9443, "label": "Shadowsocks 2022"},
    "hysteria2": {"engine": "hysteria2", "transport": "udp", "default_port": 443, "label": "Hysteria2 QUIC"},
    "tuic": {"engine": "tuic", "transport": "udp", "default_port": 28443, "label": "TUIC v5 QUIC"},
    "wireguard": {"engine": "wireguard", "transport": "udp", "default_port": 51820, "label": "WireGuard Tuned"},
}

ALT_TCP_PORTS = (443, 8443, 2053, 2083, 2087, 2096, 2082, 9443, 10443, 12443, 14443)
ALT_UDP_PORTS = (443, 28443, 51820, 18443, 38443, 48443)


def normalize_protocols(protocols=None, profile="iran-strict-2026"):
    if protocols is None:
        prof = IRAN_FILTERING_PROFILES.get(profile) or IRAN_FILTERING_PROFILES["iran-strict-2026"]
        return list(prof["protocols"])
    if isinstance(protocols, str):
        items = [x.strip().lower() for x in protocols.split(",") if x.strip()]
    else:
        items = [str(x).strip().lower() for x in protocols if str(x).strip()]
    if "all" in items:
        return list(PROTOCOL_ORDER)
    valid = []
    for p in items:
        if p not in PROTOCOL_SPECS:
            raise ValueError(f"Unsupported protocol: {p}. Choose from {', '.join(PROTOCOL_ORDER)} or 'all'")
        if p not in valid:
            valid.append(p)
    if not valid:
        raise ValueError("At least one protocol must be selected")
    return valid


def _new_user_creds(name, idx, subnet_base="10.66.66.0/24"):
    net = ipaddress.IPv4Network(subnet_base, strict=False)
    offset = 2 + idx
    max_host = int(net.num_addresses) - 2
    if offset <= max_host:
        wg_ip = str(ipaddress.IPv4Address(int(net.network_address) + offset))
    else:
        b = 66 + (offset // 250)
        c = 2 + (offset % 250)
        wg_ip = f"10.66.{min(254, b)}.{c}"
    wg_kp = generate_wireguard_keypair()
    return {
        "name": name,
        "uuid": generate_uuid(),
        "password": generate_password(20),
        "ss_psk": generate_ss2022_psk("2022-blake3-aes-128-gcm"),
        "wg_private_key": wg_kp["private_key"],
        "wg_public_key": wg_kp["public_key"],
        "wg_psk": generate_wireguard_psk(),
        "wg_ip": f"{wg_ip}/32",
    }


def normalize_users(users=None, count=1, prefix="user"):
    out = []
    seen = set()
    if users is None:
        n = max(1, int(count))
        for i in range(n):
            uname = f"{prefix}{i + 1}" if n > 1 else f"{prefix}1"
            out.append(_new_user_creds(uname, i))
        return out
    if isinstance(users, str):
        names = [x.strip() for x in users.split(",") if x.strip()]
        for i, uname in enumerate(names):
            if uname not in seen:
                seen.add(uname)
                out.append(_new_user_creds(uname, len(out)))
        return out or normalize_users(count=count, prefix=prefix)
    for item in users:
        if isinstance(item, str):
            uname = item.strip()
            if uname and uname not in seen:
                seen.add(uname)
                out.append(_new_user_creds(uname, len(out)))
        elif isinstance(item, dict):
            uname = str(item.get("name") or f"{prefix}{len(out) + 1}").strip()
            if uname not in seen:
                seen.add(uname)
                base = _new_user_creds(uname, len(out))
                base.update({k: v for k, v in item.items() if v is not None})
                out.append(base)
    return out or normalize_users(count=count, prefix=prefix)


def allocate_ports(protocols, port_overrides=None, busy_tcp=None, busy_udp=None):
    overrides = port_overrides or {}
    used_tcp = set(busy_tcp or ())
    used_udp = set(busy_udp or ())
    assigned = {}
    for proto in protocols:
        spec = PROTOCOL_SPECS[proto]
        transport = spec["transport"]
        used = used_tcp if transport == "tcp" else used_udp
        pref = overrides.get(proto, spec["default_port"])
        if pref not in used:
            port = int(pref)
        else:
            pool = ALT_TCP_PORTS if transport == "tcp" else ALT_UDP_PORTS
            port = next((c for c in pool if c not in used), None)
            if port is None:
                cand = 15000 + len(used)
                while cand in used:
                    cand += 1
                port = cand
        used.add(port)
        assigned[proto] = port
    return assigned


def create_deployment_state(
    server_ip,
    domain=None,
    sni=None,
    protocols=None,
    profile="iran-strict-2026",
    users=None,
    count=1,
    prefix="user",
    port_overrides=None,
    fragment_override=None,
    fingerprint="chrome",
    mtu=1280,
    cert_path="/etc/filternet/cert.pem",
    key_path="/etc/filternet/key.pem",
):
    sel_protocols = normalize_protocols(protocols=protocols, profile=profile)
    sel_users = normalize_users(users=users, count=count, prefix=prefix)
    ports = allocate_ports(sel_protocols, port_overrides=port_overrides)
    prof_data = IRAN_FILTERING_PROFILES.get(profile) or IRAN_FILTERING_PROFILES["iran-strict-2026"]
    reality_kp = generate_reality_keypair()
    wg_srv = generate_wireguard_keypair()
    clean_sni = sni or CLEAN_SNI_CANDIDATES[0]
    frag = dict(prof_data["fragment"])
    if fragment_override:
        frag.update(fragment_override)
    return {
        "version": 2,
        "profile": profile,
        "server_ip": server_ip,
        "domain": domain,
        "sni": clean_sni,
        "fingerprint": fingerprint,
        "protocols": sel_protocols,
        "ports": ports,
        "fragment": frag if prof_data.get("use_fragment", True) else None,
        "dns": prof_data.get("dns", "https://1.1.1.1/dns-query"),
        "reality": {
            "private_key": reality_kp["private_key"],
            "public_key": reality_kp["public_key"],
            "short_id": generate_short_id(8),
            "dest": f"{clean_sni}:443",
            "server_names": [clean_sni],
        },
        "paths": {
            "xhttp": f"/xh-{secrets.token_hex(4)}",
            "ws": f"/ws-{secrets.token_hex(4)}",
            "vmess_ws": f"/vm-{secrets.token_hex(4)}",
            "grpc": f"grpc{secrets.token_hex(3)}",
        },
        "ss2022": {
            "method": "2022-blake3-aes-128-gcm",
            "server_psk": generate_ss2022_psk("2022-blake3-aes-128-gcm"),
        },
        "hysteria2": {
            "obfs_password": generate_password(16),
        },
        "wireguard": {
            "private_key": wg_srv["private_key"],
            "public_key": wg_srv["public_key"],
            "server_cidr": "10.66.66.1/24",
            "mtu": mtu,
        },
        "tls_cert": cert_path,
        "tls_key": key_path,
        "users": sel_users,
    }


def add_users_to_state(state, usernames, prefix="user"):
    existing = list(state.get("users", []))
    used_names = {u["name"] for u in existing}
    if isinstance(usernames, int):
        names = []
        idx = 1
        while len(names) < usernames:
            cand = f"{prefix}{idx}"
            if cand not in used_names:
                names.append(cand)
            idx += 1
    elif isinstance(usernames, str):
        names = [x.strip() for x in usernames.split(",") if x.strip()]
    else:
        names = [str(x).strip() for x in usernames if str(x).strip()]
    added = []
    for name in names:
        if name in used_names:
            continue
        used_names.add(name)
        u = _new_user_creds(name, len(existing))
        existing.append(u)
        added.append(u)
    state["users"] = existing
    return added


def remove_user_from_state(state, username):
    before = len(state.get("users", []))
    state["users"] = [u for u in state.get("users", []) if u.get("name") != username]
    return len(state["users"]) < before


def _host_for_cdn(state):
    return state.get("domain") or state["server_ip"]


def _sni_for_tls(state):
    return state.get("domain") or state["sni"]


def _format_host(host):
    if ":" in host and not host.startswith("["):
        return f"[{host}]"
    return host


def build_xray_server_config(state):
    inbounds = []
    users = state["users"]
    ports = state["ports"]
    reality = state["reality"]
    paths = state["paths"]
    for proto in state["protocols"]:
        if proto not in ports:
            continue
        port = ports[proto]
        if proto == "vless-reality-vision":
            inbounds.append({
                "tag": "vless-reality-vision",
                "listen": "0.0.0.0",
                "port": port,
                "protocol": "vless",
                "settings": {
                    "clients": [{"id": u["uuid"], "email": u["name"], "flow": "xtls-rprx-vision"} for u in users],
                    "decryption": "none",
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {
                        "show": False,
                        "dest": reality["dest"],
                        "xver": 0,
                        "serverNames": reality["server_names"],
                        "privateKey": reality["private_key"],
                        "shortIds": [reality["short_id"], ""],
                    },
                },
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
            })
        elif proto == "vless-reality-xhttp":
            inbounds.append({
                "tag": "vless-reality-xhttp",
                "listen": "0.0.0.0",
                "port": port,
                "protocol": "vless",
                "settings": {
                    "clients": [{"id": u["uuid"], "email": u["name"]} for u in users],
                    "decryption": "none",
                },
                "streamSettings": {
                    "network": "xhttp",
                    "xhttpSettings": {"path": paths["xhttp"], "mode": "auto"},
                    "security": "reality",
                    "realitySettings": {
                        "show": False,
                        "dest": reality["dest"],
                        "xver": 0,
                        "serverNames": reality["server_names"],
                        "privateKey": reality["private_key"],
                        "shortIds": [reality["short_id"], ""],
                    },
                },
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
            })
        elif proto == "vless-reality-grpc":
            inbounds.append({
                "tag": "vless-reality-grpc",
                "listen": "0.0.0.0",
                "port": port,
                "protocol": "vless",
                "settings": {
                    "clients": [{"id": u["uuid"], "email": u["name"]} for u in users],
                    "decryption": "none",
                },
                "streamSettings": {
                    "network": "grpc",
                    "grpcSettings": {"serviceName": paths["grpc"]},
                    "security": "reality",
                    "realitySettings": {
                        "show": False,
                        "dest": reality["dest"],
                        "xver": 0,
                        "serverNames": reality["server_names"],
                        "privateKey": reality["private_key"],
                        "shortIds": [reality["short_id"], ""],
                    },
                },
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
            })
        elif proto == "vless-ws-cdn":
            stream = {"network": "ws", "wsSettings": {"path": paths["ws"]}}
            if state.get("domain") or state.get("tls_cert"):
                stream["security"] = "tls"
                stream["tlsSettings"] = {
                    "certificates": [{"certificateFile": state["tls_cert"], "keyFile": state["tls_key"]}]
                }
            inbounds.append({
                "tag": "vless-ws-cdn",
                "listen": "0.0.0.0",
                "port": port,
                "protocol": "vless",
                "settings": {
                    "clients": [{"id": u["uuid"], "email": u["name"]} for u in users],
                    "decryption": "none",
                },
                "streamSettings": stream,
                "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
            })
        elif proto == "vless-xhttp-cdn":
            stream = {"network": "xhttp", "xhttpSettings": {"path": paths["xhttp"] + "-cdn", "mode": "auto"}}
            if state.get("domain") or state.get("tls_cert"):
                stream["security"] = "tls"
                stream["tlsSettings"] = {
                    "certificates": [{"certificateFile": state["tls_cert"], "keyFile": state["tls_key"]}]
                }
            inbounds.append({
                "tag": "vless-xhttp-cdn",
                "listen": "0.0.0.0",
                "port": port,
                "protocol": "vless",
                "settings": {
                    "clients": [{"id": u["uuid"], "email": u["name"]} for u in users],
                    "decryption": "none",
                },
                "streamSettings": stream,
                "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
            })
        elif proto == "vmess-ws":
            stream = {"network": "ws", "wsSettings": {"path": paths["vmess_ws"]}}
            inbounds.append({
                "tag": "vmess-ws",
                "listen": "0.0.0.0",
                "port": port,
                "protocol": "vmess",
                "settings": {
                    "clients": [{"id": u["uuid"], "email": u["name"]} for u in users],
                },
                "streamSettings": stream,
                "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
            })
        elif proto == "trojan-tls":
            inbounds.append({
                "tag": "trojan-tls",
                "listen": "0.0.0.0",
                "port": port,
                "protocol": "trojan",
                "settings": {
                    "clients": [{"password": u["password"], "email": u["name"]} for u in users],
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": {
                        "certificates": [{"certificateFile": state["tls_cert"], "keyFile": state["tls_key"]}]
                    },
                },
                "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
            })
        elif proto == "ss2022":
            inbounds.append({
                "tag": "ss2022",
                "listen": "0.0.0.0",
                "port": port,
                "protocol": "shadowsocks",
                "settings": {
                    "method": state["ss2022"]["method"],
                    "password": state["ss2022"]["server_psk"],
                    "network": "tcp,udp",
                    "clients": [{"password": u["ss_psk"], "email": u["name"]} for u in users],
                },
                "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
            })
    return {
        "log": {"loglevel": "warning"},
        "inbounds": inbounds,
        "outbounds": [
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"},
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {
                    "type": "field",
                    "ip": [
                        "10.0.0.0/8",
                        "172.16.0.0/12",
                        "192.168.0.0/16",
                        "127.0.0.0/8",
                        "169.254.0.0/16",
                        "::1/128",
                        "fc00::/7",
                        "fe80::/10",
                    ],
                    "outboundTag": "block",
                },
            ],
        },
    }


def build_hysteria2_server_yaml(state):
    if "hysteria2" not in state["protocols"]:
        return None
    port = state["ports"]["hysteria2"]
    obfs_pw = state["hysteria2"]["obfs_password"]
    lines = [
        f"listen: :{port}",
        "tls:",
        f"  cert: {state['tls_cert']}",
        f"  key: {state['tls_key']}",
        "obfs:",
        "  type: salamander",
        "  salamander:",
        f"    password: {obfs_pw}",
        "auth:",
        "  type: userpass",
        "  userpass:",
    ]
    for u in state["users"]:
        lines.append(f"    {u['name']}: {u['password']}")
    lines.extend(["masquerade:", "  type: proxy", f"  proxy:", f"    url: https://{state['sni']}", "    rewriteHost: true"])
    return "\n".join(lines) + "\n"


def build_tuic_server_json(state):
    if "tuic" not in state["protocols"]:
        return None
    port = state["ports"]["tuic"]
    return {
        "server": f"[::]:{port}",
        "users": {u["uuid"]: u["password"] for u in state["users"]},
        "certificate": state["tls_cert"],
        "private_key": state["tls_key"],
        "congestion_control": "bbr",
        "alpn": ["h3"],
        "zero_rtt_handshake": False,
        "auth_timeout": "3s",
        "max_idle_time": "10s",
        "max_external_packet_size": 1500,
        "gc_interval": "3s",
        "gc_lifetime": "15s",
        "log_level": "warn",
    }


def build_wireguard_server_conf(state):
    if "wireguard" not in state["protocols"]:
        return None
    port = state["ports"]["wireguard"]
    wg = state["wireguard"]
    lines = [
        "[Interface]",
        f"Address = {wg['server_cidr']}",
        f"ListenPort = {port}",
        f"PrivateKey = {wg['private_key']}",
        f"MTU = {wg.get('mtu', 1280)}",
    ]
    for u in state["users"]:
        lines.extend([
            "",
            "[Peer]",
            f"PublicKey = {u['wg_public_key']}",
            f"PresharedKey = {u['wg_psk']}",
            f"AllowedIPs = {u['wg_ip']}",
        ])
    return "\n".join(lines) + "\n"


def generate_server_configs(state):
    files = {}
    xray_cfg = build_xray_server_config(state)
    if xray_cfg["inbounds"]:
        files["xray/config.json"] = json.dumps(xray_cfg, indent=2) + "\n"
    hy2_yaml = build_hysteria2_server_yaml(state)
    if hy2_yaml:
        files["hysteria/config.yaml"] = hy2_yaml
    tuic_cfg = build_tuic_server_json(state)
    if tuic_cfg:
        files["tuic/config.json"] = json.dumps(tuic_cfg, indent=2) + "\n"
    wg_srv = build_wireguard_server_conf(state)
    if wg_srv:
        files["wireguard/wg0.conf"] = wg_srv
    return files


def build_user_uri(state, user, proto):
    host = _format_host(_host_for_cdn(state) if proto.endswith("-cdn") or proto == "vmess-ws" else state["server_ip"])
    ip_host = _format_host(state["server_ip"])
    port = state["ports"][proto]
    sni = state["sni"]
    fp = state["fingerprint"]
    pbk = state["reality"]["public_key"]
    sid = state["reality"]["short_id"]
    paths = state["paths"]
    tag = quote(f"V7-{user['name']}-{proto}", safe="-._")
    if proto == "vless-reality-vision":
        return f"vless://{user['uuid']}@{ip_host}:{port}?encryption=none&flow=xtls-rprx-vision&security=reality&sni={sni}&fp={fp}&pbk={pbk}&sid={sid}&type=tcp&headerType=none#{tag}"
    if proto == "vless-reality-xhttp":
        return f"vless://{user['uuid']}@{ip_host}:{port}?encryption=none&security=reality&sni={sni}&fp={fp}&pbk={pbk}&sid={sid}&type=xhttp&path={quote(paths['xhttp'])}&mode=auto#{tag}"
    if proto == "vless-reality-grpc":
        return f"vless://{user['uuid']}@{ip_host}:{port}?encryption=none&security=reality&sni={sni}&fp={fp}&pbk={pbk}&sid={sid}&type=grpc&serviceName={paths['grpc']}&mode=gun#{tag}"
    if proto == "vless-ws-cdn":
        tls_sni = _sni_for_tls(state)
        return f"vless://{user['uuid']}@{host}:{port}?encryption=none&security=tls&sni={tls_sni}&fp={fp}&type=ws&host={tls_sni}&path={quote(paths['ws'])}&allowInsecure=1#{tag}"
    if proto == "vless-xhttp-cdn":
        tls_sni = _sni_for_tls(state)
        return f"vless://{user['uuid']}@{host}:{port}?encryption=none&security=tls&sni={tls_sni}&fp={fp}&type=xhttp&host={tls_sni}&path={quote(paths['xhttp'] + '-cdn')}&mode=auto&allowInsecure=1#{tag}"
    if proto == "vmess-ws":
        vm_obj = {
            "v": "2",
            "ps": f"V7-{user['name']}-vmess-ws",
            "add": _host_for_cdn(state),
            "port": str(port),
            "id": user["uuid"],
            "aid": "0",
            "scy": "auto",
            "net": "ws",
            "type": "none",
            "host": _sni_for_tls(state),
            "path": paths["vmess_ws"],
            "tls": "tls" if state.get("domain") else "",
            "sni": _sni_for_tls(state) if state.get("domain") else "",
        }
        b64 = base64.b64encode(json.dumps(vm_obj, separators=(",", ":")).encode("utf-8")).decode("ascii")
        return f"vmess://{b64}"
    if proto == "trojan-tls":
        tls_sni = _sni_for_tls(state)
        return f"trojan://{quote(user['password'])}@{ip_host}:{port}?security=tls&sni={tls_sni}&fp={fp}&type=tcp&allowInsecure=1#{tag}"
    if proto == "ss2022":
        cred = f"{state['ss2022']['method']}:{state['ss2022']['server_psk']}:{user['ss_psk']}"
        b64 = base64.urlsafe_b64encode(cred.encode("utf-8")).decode("ascii")
        return f"ss://{b64}@{ip_host}:{port}#{tag}"
    if proto == "hysteria2":
        tls_sni = _sni_for_tls(state)
        obfs_pw = state["hysteria2"]["obfs_password"]
        return f"hy2://{quote(user['name'])}:{quote(user['password'])}@{ip_host}:{port}/?sni={tls_sni}&obfs=salamander&obfs-password={quote(obfs_pw)}&insecure=1#{tag}"
    if proto == "tuic":
        tls_sni = _sni_for_tls(state)
        return f"tuic://{user['uuid']}:{quote(user['password'])}@{ip_host}:{port}/?sni={tls_sni}&alpn=h3&congestion_control=bbr&allow_insecure=1#{tag}"
    if proto == "wireguard":
        wg = state["wireguard"]
        return (
            f"wireguard://{quote(user['wg_private_key'])}@{ip_host}:{port}/"
            f"?address={quote(user['wg_ip'])}&publickey={quote(wg['public_key'])}"
            f"&presharedkey={quote(user['wg_psk'])}&mtu={wg.get('mtu', 1280)}#{tag}"
        )
    raise ValueError(f"Unknown protocol: {proto}")


def build_xray_client_outbound(state, user, proto, use_fragment=True):
    port = state["ports"][proto]
    ip = state["server_ip"]
    sni = state["sni"]
    fp = state["fingerprint"]
    pbk = state["reality"]["public_key"]
    sid = state["reality"]["short_id"]
    paths = state["paths"]
    tag = f"proxy-{proto}"
    if proto == "vless-reality-vision":
        stream = {
            "network": "tcp",
            "security": "reality",
            "realitySettings": {"serverName": sni, "fingerprint": fp, "publicKey": pbk, "shortId": sid, "spiderX": "/"},
        }
        ob = {
            "tag": tag,
            "protocol": "vless",
            "settings": {"vnext": [{"address": ip, "port": port, "users": [{"id": user["uuid"], "encryption": "none", "flow": "xtls-rprx-vision"}]}]},
            "streamSettings": stream,
        }
    elif proto == "vless-reality-xhttp":
        stream = {
            "network": "xhttp",
            "xhttpSettings": {"path": paths["xhttp"], "mode": "auto"},
            "security": "reality",
            "realitySettings": {"serverName": sni, "fingerprint": fp, "publicKey": pbk, "shortId": sid, "spiderX": "/"},
        }
        ob = {
            "tag": tag,
            "protocol": "vless",
            "settings": {"vnext": [{"address": ip, "port": port, "users": [{"id": user["uuid"], "encryption": "none"}]}]},
            "streamSettings": stream,
        }
    elif proto == "vless-reality-grpc":
        stream = {
            "network": "grpc",
            "grpcSettings": {"serviceName": paths["grpc"]},
            "security": "reality",
            "realitySettings": {"serverName": sni, "fingerprint": fp, "publicKey": pbk, "shortId": sid, "spiderX": "/"},
        }
        ob = {
            "tag": tag,
            "protocol": "vless",
            "settings": {"vnext": [{"address": ip, "port": port, "users": [{"id": user["uuid"], "encryption": "none"}]}]},
            "streamSettings": stream,
        }
    elif proto in ("vless-ws-cdn", "vless-xhttp-cdn"):
        cdn_host = _host_for_cdn(state)
        tls_sni = _sni_for_tls(state)
        net_key = "ws" if proto == "vless-ws-cdn" else "xhttp"
        stream = {
            "network": net_key,
            "security": "tls",
            "tlsSettings": {"serverName": tls_sni, "fingerprint": fp, "allowInsecure": True},
        }
        if net_key == "ws":
            stream["wsSettings"] = {"path": paths["ws"], "headers": {"Host": tls_sni}}
        else:
            stream["xhttpSettings"] = {"path": paths["xhttp"] + "-cdn", "host": tls_sni, "mode": "auto"}
        ob = {
            "tag": tag,
            "protocol": "vless",
            "settings": {"vnext": [{"address": cdn_host, "port": port, "users": [{"id": user["uuid"], "encryption": "none"}]}]},
            "streamSettings": stream,
        }
    elif proto == "vmess-ws":
        cdn_host = _host_for_cdn(state)
        stream = {"network": "ws", "wsSettings": {"path": paths["vmess_ws"], "headers": {"Host": _sni_for_tls(state)}}}
        if state.get("domain"):
            stream["security"] = "tls"
            stream["tlsSettings"] = {"serverName": _sni_for_tls(state), "fingerprint": fp}
        ob = {
            "tag": tag,
            "protocol": "vmess",
            "settings": {"vnext": [{"address": cdn_host, "port": port, "users": [{"id": user["uuid"], "security": "auto"}]}]},
            "streamSettings": stream,
        }
    elif proto == "trojan-tls":
        stream = {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": _sni_for_tls(state), "fingerprint": fp, "allowInsecure": True}}
        ob = {
            "tag": tag,
            "protocol": "trojan",
            "settings": {"servers": [{"address": ip, "port": port, "password": user["password"]}]},
            "streamSettings": stream,
        }
    elif proto == "ss2022":
        ob = {
            "tag": tag,
            "protocol": "shadowsocks",
            "settings": {
                "servers": [
                    {
                        "address": ip,
                        "port": port,
                        "method": state["ss2022"]["method"],
                        "password": f"{state['ss2022']['server_psk']}:{user['ss_psk']}",
                    }
                ]
            },
            "streamSettings": {"network": "tcp"},
        }
    else:
        return None
    if use_fragment:
        ob["streamSettings"]["sockopt"] = {"dialerProxy": "fragment", "tcpNoDelay": True}
    return ob


def build_xray_client_json(state, user):
    frag_cfg = state.get("fragment")
    use_frag = bool(frag_cfg)
    outbounds = []
    for p in state["protocols"]:
        ob = build_xray_client_outbound(state, user, p, use_fragment=use_frag)
        if ob:
            outbounds.append(ob)
    if not outbounds:
        return None
    if use_frag:
        outbounds.append({
            "tag": "fragment",
            "protocol": "freedom",
            "settings": {
                "domainStrategy": "AsIs",
                "fragment": frag_cfg,
            },
            "streamSettings": {
                "sockopt": {"tcpNoDelay": True, "tcpKeepAliveIdle": 100},
            },
        })
    outbounds.extend([
        {"tag": "direct", "protocol": "freedom"},
        {"tag": "block", "protocol": "blackhole"},
    ])
    return {
        "log": {"loglevel": "warning"},
        "dns": {
            "servers": [
                state.get("dns", "https://1.1.1.1/dns-query"),
                {"address": "localhost", "domains": ["geosite:ir"]},
            ]
        },
        "inbounds": [
            {"tag": "socks-in", "port": 10808, "listen": "127.0.0.1", "protocol": "socks", "settings": {"udp": True}},
            {"tag": "http-in", "port": 10809, "listen": "127.0.0.1", "protocol": "http"},
        ],
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [
                {"type": "field", "domain": ["geosite:ir", "domain:.ir"], "outboundTag": "direct"},
                {"type": "field", "ip": ["geoip:ir", "geoip:private"], "outboundTag": "direct"},
                {"type": "field", "port": "0-65535", "outboundTag": outbounds[0]["tag"]},
            ],
        },
    }


def build_singbox_client_json(state, user):
    outbounds = []
    tags = []
    ip = state["server_ip"]
    sni = state["sni"]
    fp = state["fingerprint"]
    pbk = state["reality"]["public_key"]
    sid = state["reality"]["short_id"]
    paths = state["paths"]
    for p in state["protocols"]:
        port = state["ports"][p]
        tag = f"{user['name']}-{p}"
        if p == "vless-reality-vision":
            outbounds.append({
                "type": "vless",
                "tag": tag,
                "server": ip,
                "server_port": port,
                "uuid": user["uuid"],
                "flow": "xtls-rprx-vision",
                "tls": {"enabled": True, "server_name": sni, "utls": {"enabled": True, "fingerprint": fp}, "reality": {"enabled": True, "public_key": pbk, "short_id": sid}},
            })
            tags.append(tag)
        elif p == "vless-reality-grpc":
            outbounds.append({
                "type": "vless",
                "tag": tag,
                "server": ip,
                "server_port": port,
                "uuid": user["uuid"],
                "tls": {"enabled": True, "server_name": sni, "utls": {"enabled": True, "fingerprint": fp}, "reality": {"enabled": True, "public_key": pbk, "short_id": sid}},
                "transport": {"type": "grpc", "service_name": paths["grpc"]},
            })
            tags.append(tag)
        elif p == "vless-ws-cdn":
            tls_sni = _sni_for_tls(state)
            outbounds.append({
                "type": "vless",
                "tag": tag,
                "server": _host_for_cdn(state),
                "server_port": port,
                "uuid": user["uuid"],
                "tls": {"enabled": True, "server_name": tls_sni, "insecure": True, "utls": {"enabled": True, "fingerprint": fp}},
                "transport": {"type": "ws", "path": paths["ws"], "headers": {"Host": tls_sni}},
            })
            tags.append(tag)
        elif p == "vmess-ws":
            tls_sni = _sni_for_tls(state)
            ob = {
                "type": "vmess",
                "tag": tag,
                "server": _host_for_cdn(state),
                "server_port": port,
                "uuid": user["uuid"],
                "security": "auto",
                "transport": {"type": "ws", "path": paths["vmess_ws"], "headers": {"Host": tls_sni}},
            }
            if state.get("domain"):
                ob["tls"] = {"enabled": True, "server_name": tls_sni}
            outbounds.append(ob)
            tags.append(tag)
        elif p == "trojan-tls":
            outbounds.append({
                "type": "trojan",
                "tag": tag,
                "server": ip,
                "server_port": port,
                "password": user["password"],
                "tls": {"enabled": True, "server_name": _sni_for_tls(state), "insecure": True, "utls": {"enabled": True, "fingerprint": fp}},
            })
            tags.append(tag)
        elif p == "ss2022":
            outbounds.append({
                "type": "shadowsocks",
                "tag": tag,
                "server": ip,
                "server_port": port,
                "method": state["ss2022"]["method"],
                "password": f"{state['ss2022']['server_psk']}:{user['ss_psk']}",
            })
            tags.append(tag)
        elif p == "hysteria2":
            outbounds.append({
                "type": "hysteria2",
                "tag": tag,
                "server": ip,
                "server_port": port,
                "password": f"{user['name']}:{user['password']}",
                "obfs": {"type": "salamander", "password": state["hysteria2"]["obfs_password"]},
                "tls": {"enabled": True, "server_name": _sni_for_tls(state), "insecure": True},
            })
            tags.append(tag)
        elif p == "tuic":
            outbounds.append({
                "type": "tuic",
                "tag": tag,
                "server": ip,
                "server_port": port,
                "uuid": user["uuid"],
                "password": user["password"],
                "congestion_control": "bbr",
                "tls": {"enabled": True, "server_name": _sni_for_tls(state), "insecure": True, "alpn": ["h3"]},
            })
            tags.append(tag)
    if not tags:
        return None
    selector = {"type": "selector", "tag": "proxy", "outbounds": ["auto"] + tags, "default": "auto"}
    urltest = {"type": "urltest", "tag": "auto", "outbounds": tags, "url": "https://www.gstatic.com/generate_204", "interval": "5m"}
    return {
        "log": {"level": "warn"},
        "dns": {
            "servers": [
                {"tag": "remote-doh", "address": state.get("dns", "https://1.1.1.1/dns-query"), "detour": "proxy"},
                {"tag": "direct-dns", "address": "local", "detour": "direct"},
            ],
            "rules": [{"domain_suffix": [".ir"], "server": "direct-dns"}],
        },
        "inbounds": [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 10808}],
        "outbounds": [selector, urltest] + outbounds + [{"type": "direct", "tag": "direct"}],
        "route": {
            "final": "proxy",
            "rules": [{"domain_suffix": [".ir"], "outbound": "direct"}, {"ip_is_private": True, "outbound": "direct"}],
        },
    }


def build_clash_meta_yaml(state, user):
    ip = state["server_ip"]
    sni = state["sni"]
    fp = state["fingerprint"]
    pbk = state["reality"]["public_key"]
    sid = state["reality"]["short_id"]
    paths = state["paths"]
    proxies = []
    names = []
    for p in state["protocols"]:
        port = state["ports"][p]
        pname = f"{user['name']}-{p}"
        if p == "vless-reality-vision":
            proxies.extend([
                f"  - name: {pname}",
                "    type: vless",
                f"    server: {ip}",
                f"    port: {port}",
                f"    uuid: {user['uuid']}",
                "    network: tcp",
                "    tls: true",
                "    udp: true",
                "    flow: xtls-rprx-vision",
                f"    servername: {sni}",
                f"    client-fingerprint: {fp}",
                "    reality-opts:",
                f"      public-key: {pbk}",
                f"      short-id: {sid}",
            ])
            names.append(pname)
        elif p == "vless-reality-grpc":
            proxies.extend([
                f"  - name: {pname}",
                "    type: vless",
                f"    server: {ip}",
                f"    port: {port}",
                f"    uuid: {user['uuid']}",
                "    network: grpc",
                "    tls: true",
                "    udp: true",
                f"    servername: {sni}",
                f"    client-fingerprint: {fp}",
                "    grpc-opts:",
                f"      grpc-service-name: {paths['grpc']}",
                "    reality-opts:",
                f"      public-key: {pbk}",
                f"      short-id: {sid}",
            ])
            names.append(pname)
        elif p == "vmess-ws":
            tls_sni = _sni_for_tls(state)
            proxies.extend([
                f"  - name: {pname}",
                "    type: vmess",
                f"    server: {_host_for_cdn(state)}",
                f"    port: {port}",
                f"    uuid: {user['uuid']}",
                "    alterId: 0",
                "    cipher: auto",
                "    network: ws",
                f"    tls: {'true' if state.get('domain') else 'false'}",
                f"    servername: {tls_sni}",
                "    ws-opts:",
                f"      path: {paths['vmess_ws']}",
                "      headers:",
                f"        Host: {tls_sni}",
            ])
            names.append(pname)
        elif p == "vless-ws-cdn":
            tls_sni = _sni_for_tls(state)
            proxies.extend([
                f"  - name: {pname}",
                "    type: vless",
                f"    server: {_host_for_cdn(state)}",
                f"    port: {port}",
                f"    uuid: {user['uuid']}",
                "    network: ws",
                "    tls: true",
                "    skip-cert-verify: true",
                f"    servername: {tls_sni}",
                f"    client-fingerprint: {fp}",
                "    ws-opts:",
                f"      path: {paths['ws']}",
                "      headers:",
                f"        Host: {tls_sni}",
            ])
            names.append(pname)
        elif p == "trojan-tls":
            proxies.extend([
                f"  - name: {pname}",
                "    type: trojan",
                f"    server: {ip}",
                f"    port: {port}",
                f"    password: {user['password']}",
                f"    sni: {_sni_for_tls(state)}",
                "    skip-cert-verify: true",
                f"    client-fingerprint: {fp}",
            ])
            names.append(pname)
        elif p == "ss2022":
            proxies.extend([
                f"  - name: {pname}",
                "    type: ss",
                f"    server: {ip}",
                f"    port: {port}",
                f"    cipher: {state['ss2022']['method']}",
                f"    password: \"{state['ss2022']['server_psk']}:{user['ss_psk']}\"",
                "    udp: true",
            ])
            names.append(pname)
        elif p == "hysteria2":
            proxies.extend([
                f"  - name: {pname}",
                "    type: hysteria2",
                f"    server: {ip}",
                f"    port: {port}",
                f"    password: \"{user['name']}:{user['password']}\"",
                f"    sni: {_sni_for_tls(state)}",
                "    skip-cert-verify: true",
                "    obfs: salamander",
                f"    obfs-password: {state['hysteria2']['obfs_password']}",
            ])
            names.append(pname)
        elif p == "tuic":
            proxies.extend([
                f"  - name: {pname}",
                "    type: tuic",
                f"    server: {ip}",
                f"    port: {port}",
                f"    uuid: {user['uuid']}",
                f"    password: {user['password']}",
                f"    sni: {_sni_for_tls(state)}",
                "    skip-cert-verify: true",
                "    alpn:",
                "      - h3",
                "    congestion-controller: bbr",
            ])
            names.append(pname)
    if not names:
        return None
    lines = [
        "mixed-port: 7890",
        "allow-lan: false",
        "mode: rule",
        "log-level: warning",
        "dns:",
        "  enable: true",
        "  enhanced-mode: fake-ip",
        "  nameserver:",
        f"    - {state.get('dns', 'https://1.1.1.1/dns-query')}",
        "proxies:",
    ] + proxies + [
        "proxy-groups:",
        "  - name: PROXY",
        "    type: select",
        "    proxies:",
        "      - AUTO-BEST",
    ] + [f"      - {n}" for n in names] + [
        "  - name: AUTO-BEST",
        "    type: url-test",
        "    url: https://www.gstatic.com/generate_204",
        "    interval: 300",
        "    proxies:",
    ] + [f"      - {n}" for n in names] + [
        "rules:",
        "  - DOMAIN-SUFFIX,ir,DIRECT",
        "  - GEOIP,IR,DIRECT,no-resolve",
        "  - MATCH,PROXY",
    ]
    return "\n".join(lines) + "\n"


def build_wireguard_client_conf(state, user):
    if "wireguard" not in state["protocols"]:
        return None
    wg = state["wireguard"]
    port = state["ports"]["wireguard"]
    host = _format_host(state["server_ip"])
    return "\n".join([
        "[Interface]",
        f"PrivateKey = {user['wg_private_key']}",
        f"Address = {user['wg_ip']}",
        "DNS = 1.1.1.1",
        f"MTU = {wg.get('mtu', 1280)}",
        "",
        "[Peer]",
        f"PublicKey = {wg['public_key']}",
        f"PresharedKey = {user['wg_psk']}",
        f"Endpoint = {host}:{port}",
        "AllowedIPs = 0.0.0.0/0",
        "PersistentKeepalive = 25",
    ]) + "\n"


def build_user_bundle(state, user):
    uris = {}
    uri_list = []
    for p in state["protocols"]:
        u = build_user_uri(state, user, p)
        uris[p] = u
        uri_list.append(u)
    sub_plain = "\n".join(uri_list)
    sub_b64 = base64.b64encode(sub_plain.encode("utf-8")).decode("ascii")
    return {
        "user": user["name"],
        "uris": uris,
        "subscription_txt": sub_plain + "\n",
        "subscription_b64": sub_b64,
        "xray_json": build_xray_client_json(state, user),
        "singbox_json": build_singbox_client_json(state, user),
        "clash_meta_yaml": build_clash_meta_yaml(state, user),
        "wireguard_conf": build_wireguard_client_conf(state, user),
    }


def export_bundle_to_dir(state, out_dir):
    import pathlib

    base = pathlib.Path(out_dir)
    base.mkdir(parents=True, exist_ok=True)
    srv_dir = base / "server"
    srv_files = generate_server_configs(state)
    written = []
    for rel, content in srv_files.items():
        fp = srv_dir / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(content, encoding="utf-8")
        written.append(str(fp))
    all_subs = []
    for u in state["users"]:
        b = build_user_bundle(state, u)
        udir = base / "clients" / u["name"]
        udir.mkdir(parents=True, exist_ok=True)
        (udir / "uris.txt").write_text(b["subscription_txt"], encoding="utf-8")
        written.append(str(udir / "uris.txt"))
        (udir / "subscription.b64.txt").write_text(b["subscription_b64"] + "\n", encoding="utf-8")
        written.append(str(udir / "subscription.b64.txt"))
        all_subs.extend(b["uris"].values())
        if b["xray_json"]:
            (udir / "xray-client.json").write_text(json.dumps(b["xray_json"], indent=2) + "\n", encoding="utf-8")
            written.append(str(udir / "xray-client.json"))
        if b["singbox_json"]:
            (udir / "singbox-client.json").write_text(json.dumps(b["singbox_json"], indent=2) + "\n", encoding="utf-8")
            written.append(str(udir / "singbox-client.json"))
        if b["clash_meta_yaml"]:
            (udir / "clash-meta.yaml").write_text(b["clash_meta_yaml"], encoding="utf-8")
            written.append(str(udir / "clash-meta.yaml"))
        if b["wireguard_conf"]:
            (udir / "wireguard.conf").write_text(b["wireguard_conf"], encoding="utf-8")
            written.append(str(udir / "wireguard.conf"))
    (base / "all-uris.txt").write_text("\n".join(all_subs) + "\n", encoding="utf-8")
    (base / "state.json").write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    written.extend([str(base / "all-uris.txt"), str(base / "state.json")])
    return written
