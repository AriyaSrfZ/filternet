import concurrent.futures
import errno
import json
import os
import platform
import shutil
import socket
import ssl
import time
import urllib.request

CLEAN_SNI_CANDIDATES = (
    "speed.cloudflare.com",
    "www.microsoft.com",
    "ajax.googleapis.com",
    "fonts.googleapis.com",
    "dl.google.com",
    "cdn.jsdelivr.net",
    "www.apple.com",
    "itunes.apple.com",
    "aws.amazon.com",
    "d1.awsstatic.com",
    "www.oracle.com",
    "www.nvidia.com",
    "www.amd.com",
    "www.samsung.com",
    "download.mozilla.org",
    "www.bing.com",
)

BLOCKED_SNI_PATTERNS = (
    "twitter.com",
    "x.com",
    "t.co",
    "youtube.com",
    "youtu.be",
    "instagram.com",
    "facebook.com",
    "fb.com",
    "telegram.org",
    "t.me",
    "whatsapp.com",
    "wikipedia.org",
    "tiktok.com",
    "reddit.com",
    "bbc.com",
    "cnn.com",
    "discord.com",
    "signal.org",
    "pages.dev",
    "netlify.app",
    "herokuapp.com",
    "firebaseapp.com",
    "digitaloceanspaces.com",
)

HIGH_RISK_ASN_KEYWORDS = (
    "digitalocean",
    "linode",
    "akamai connected cloud",
    "ovh",
    "amazon",
    "aws",
    "alibaba",
    "oracle",
    "upcloud",
)

MEDIUM_RISK_ASN_KEYWORDS = (
    "hetzner",
    "contabo",
    "scaleway",
    "ionos",
    "hostinger",
    "aruba",
    "leaseweb",
)

IRAN_FILTERING_PROFILES = {
    "iran-strict-2026": {
        "title": "Iran Strict Dec-2026 (Heavy Early RST + UDP/QUIC Drop + SNI Inspection)",
        "protocols": ["vless-reality-vision", "vless-reality-xhttp", "trojan-tls", "ss2022"],
        "use_fragment": True,
        "fragment": {"packets": "tlshello", "length": "10-30", "interval": "1-5"},
        "dns": "https://1.1.1.1/dns-query",
        "avoid_udp_primary": True,
        "notes": "Recommended default for AS197207/AS58224 post-Dec-2026 where UDP/QUIC is dropped and RST arrives at 51ms.",
    },
    "iran-mobile-mci": {
        "title": "Iran Mobile MCI / Irancell (XHTTP Packet Split + Reality Vision + rec_split_2 + CDN Fallback)",
        "protocols": ["vless-reality-xhttp", "vless-reality-vision", "vless-ws-cdn", "trojan-tls"],
        "use_fragment": True,
        "fragment": {"packets": "tlshello", "length": "5-20", "interval": "1-3"},
        "dns": "https://9.9.9.9/dns-query",
        "avoid_udp_primary": True,
        "notes": "Updated Dec-18-2026 for AS197207: TCP/53 & 5353 DNS poisoned, dual-TTL RST (TTL=60 + TTL=191/192), 6/6 Fastly POPs stalled, 1.1.1.1 DoH H1 broken (prefer 9.9.9.9/8.8.8.8/94.140.14.14), rec_split_2/5 bypass 11/11.",
    },
    "iran-cdn-rescue": {
        "title": "Iran CDN Rescue (For High-Risk / Degraded IPs: DO, Linode, OVH)",
        "protocols": ["vless-ws-cdn", "vless-xhttp-cdn", "vmess-ws", "vless-reality-vision"],
        "use_fragment": True,
        "fragment": {"packets": "tlshello", "length": "10-25", "interval": "2-5"},
        "dns": "https://1.1.1.1/dns-query",
        "avoid_udp_primary": True,
        "notes": "Fronts dirty datacenter IPs behind Cloudflare/clean CDN edge with TLS Fragment to bypass Hop-30 blackholes.",
    },
    "iran-balanced": {
        "title": "Iran Balanced Multi-Stack (Reality + XHTTP + Hysteria2 + WireGuard)",
        "protocols": ["vless-reality-vision", "vless-reality-xhttp", "hysteria2", "tuic", "wireguard"],
        "use_fragment": True,
        "fragment": {"packets": "tlshello", "length": "10-30", "interval": "1-5"},
        "dns": "https://1.1.1.1/dns-query",
        "avoid_udp_primary": False,
        "notes": "Deploys both anti-DPI TCP stacks for restricted ISPs and high-speed UDP/WG stacks for cleaner fiber/VDSL lines.",
    },
    "iran-adsl-tci": {
        "title": "Iran TCI/Mokhaberat ADSL AS58224 (TCP/443 Only + split_2b Fragment + No UDP)",
        "protocols": ["vless-reality-xhttp", "vless-reality-vision", "trojan-tls"],
        "use_fragment": True,
        "fragment": {"packets": "tlshello", "length": "2-10", "interval": "1-3"},
        "dns": "https://1.1.1.1/dns-query",
        "avoid_udp_primary": True,
        "notes": "Tuned for AS58224 where inline HTTP 302 (TTL=54) is injected into TLS/443 & DoT/853, 14 alt ports (8443/2083/51820) and 100% UDP/QUIC are dropped, and 2-byte TCP split (split_2b) bypasses 100%.",
    },
}


def is_clean_sni_name(sni):
    low = (sni or "").strip().lower()
    if not low or "." not in low:
        return False
    if low.endswith(".ir"):
        return False
    return not any(pat in low for pat in BLOCKED_SNI_PATTERNS)


def probe_sni_tls13_h2(sni, port=443, timeout=2.5):
    res = {
        "sni": sni,
        "ok": False,
        "tls_version": None,
        "alpn": None,
        "ms": None,
        "clean_pattern": is_clean_sni_name(sni),
        "score": 0,
        "err": None,
    }
    if not res["clean_pattern"]:
        res["err"] = "Blocked or undesirable SNI pattern"
        return res
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    t0 = time.monotonic()
    sock = None
    tls_sock = None
    try:
        sock = socket.create_connection((sni, port), timeout=timeout)
        sock.settimeout(timeout)
        tls_sock = ctx.wrap_socket(sock, server_hostname=sni)
        ms = round((time.monotonic() - t0) * 1000.0, 2)
        ver = tls_sock.version()
        alpn = tls_sock.selected_alpn_protocol()
        res["tls_version"] = ver
        res["alpn"] = alpn
        res["ms"] = ms
        res["ok"] = ver == "TLSv1.3" and alpn == "h2"
        if ver == "TLSv1.3":
            score = 100
            if alpn == "h2":
                score += 50
            score -= min(90, int(ms / 10.0))
            res["score"] = max(1, score)
        elif ver == "TLSv1.2":
            res["score"] = 20
        return res
    except Exception as e:
        res["err"] = f"{type(e).__name__}: {e}"
        return res
    finally:
        for obj in (tls_sock, sock):
            if obj is not None:
                try:
                    obj.close()
                except Exception:
                    pass


def scan_clean_snis(candidates=None, limit=8, timeout=2.5, max_workers=8):
    pool = list(candidates) if candidates else list(CLEAN_SNI_CANDIDATES)
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
        futs = [ex.submit(probe_sni_tls13_h2, sni, 443, timeout) for sni in pool]
        results = [f.result() for f in futs]
    results.sort(key=lambda r: (1 if r["ok"] else 0, r["score"], -(r["ms"] or 9999.0)), reverse=True)
    return results[:limit] if limit else results


def classify_vps_provider(org_or_asn):
    text = (org_or_asn or "").lower()
    if any(k in text for k in HIGH_RISK_ASN_KEYWORDS):
        return {
            "risk": "high",
            "reason": "Provider IP blocks (DO/Linode/OVH/AWS) showed 35%-75% packet loss and Hop-30 throttling in Dec-2026 MCI Audit.",
            "recommended_profile": "iran-cdn-rescue",
        }
    if any(k in text for k in MEDIUM_RISK_ASN_KEYWORDS):
        return {
            "risk": "medium",
            "reason": "Datacenter experiences selective SNI resets; Reality Vision + XHTTP + TLS Fragment bypasses filtering cleanly.",
            "recommended_profile": "iran-strict-2026",
        }
    if "vultr" in text or "cloudflare" in text or "aeza" in text:
        return {
            "risk": "low",
            "reason": "Clean EU/NA transit in Dec-2026 benchmark (Vultr AMS ~18 Mbps direct) suitable for all primary stacks.",
            "recommended_profile": "iran-strict-2026",
        }
    return {
        "risk": "medium",
        "reason": "Standard international VPS hosting; Reality Vision + XHTTP recommended for Dec-2026 Iran resilience.",
        "recommended_profile": "iran-strict-2026",
    }


def detect_system_capabilities():
    arch = platform.machine().lower()
    if arch in ("x86_64", "amd64"):
        norm_arch = "amd64"
    elif arch in ("aarch64", "arm64"):
        norm_arch = "arm64"
    else:
        norm_arch = arch
    bbr_active = False
    cc = "unknown"
    try:
        with open("/proc/sys/net/ipv4/tcp_congestion_control", "r", encoding="utf-8") as f:
            cc = f.read().strip()
            bbr_active = cc == "bbr"
    except OSError:
        pass
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    return {
        "os": platform.system().lower(),
        "arch": norm_arch,
        "cpu_count": os.cpu_count() or 1,
        "bbr_active": bbr_active,
        "congestion_control": cc,
        "is_root": is_root,
        "has_systemctl": bool(shutil.which("systemctl")),
    }


def _is_proc_port_listening(proto_file, port):
    hex_port = f":{port:04X}"
    try:
        with open(proto_file, "r", encoding="utf-8") as f:
            lines = f.read().splitlines()[1:]
        for line in lines:
            cols = line.split()
            if len(cols) >= 4 and cols[1].endswith(hex_port):
                if proto_file.endswith("tcp") and cols[3] == "0A":
                    return True
                if proto_file.endswith("udp"):
                    return True
    except OSError:
        pass
    return False


def check_local_ports(ports=(443, 8443, 2053, 2083, 2087, 2096, 51820)):
    status = {}
    for p in ports:
        tcp_free = True
        udp_free = True
        s1 = None
        s2 = None
        try:
            s1 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s1.bind(("0.0.0.0", p))
        except OSError as e:
            if e.errno in (errno.EACCES, errno.EPERM):
                chk = None
                try:
                    chk = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    chk.settimeout(0.35)
                    tcp_free = (chk.connect_ex(("127.0.0.1", p)) != 0) and (not _is_proc_port_listening("/proc/net/tcp", p))
                except OSError:
                    tcp_free = not _is_proc_port_listening("/proc/net/tcp", p)
                finally:
                    if chk:
                        try:
                            chk.close()
                        except Exception:
                            pass
            else:
                tcp_free = False
        finally:
            if s1:
                try:
                    s1.close()
                except Exception:
                    pass
        try:
            s2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s2.bind(("0.0.0.0", p))
        except OSError as e:
            if e.errno in (errno.EACCES, errno.EPERM):
                udp_free = not _is_proc_port_listening("/proc/net/udp", p)
            else:
                udp_free = False
        finally:
            if s2:
                try:
                    s2.close()
                except Exception:
                    pass
        status[p] = {"tcp_free": tcp_free, "udp_free": udp_free}
    return status


def _fetch_public_info(timeout=2.5):
    for url in ("https://ipinfo.io/json", "https://api.ipify.org?format=json"):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "FilterNet/2.0"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
                if data.get("ip"):
                    return data
        except Exception:
            continue
    return {}


def inspect_vps(public_ip=None, domain=None, provider=None, scan_snis=True, lookup_asn=True, check_ports=True, profile_override=None):
    sys_caps = detect_system_capabilities()
    ip = public_ip
    org = provider or ""
    country = None
    if (not ip or (lookup_asn and not org)) and lookup_asn:
        info = _fetch_public_info()
        if not ip:
            ip = info.get("ip")
        if not org:
            org = info.get("org") or ""
        country = info.get("country")
    if not ip:
        ip = "127.0.0.1"
    risk_info = classify_vps_provider(org)
    profile_key = profile_override if profile_override in IRAN_FILTERING_PROFILES else risk_info["recommended_profile"]
    if domain and profile_key == "iran-strict-2026" and risk_info["risk"] == "high":
        profile_key = "iran-cdn-rescue"
    profile = IRAN_FILTERING_PROFILES[profile_key]
    ports_info = check_local_ports() if check_ports else {}
    sni_results = scan_clean_snis(limit=6) if scan_snis else []
    healthy_snis = [r["sni"] for r in sni_results if r["ok"]]
    best_sni = healthy_snis[0] if healthy_snis else CLEAN_SNI_CANDIDATES[0]
    warnings = []
    if risk_info["risk"] == "high" and not domain:
        warnings.append("High-risk provider detected without --domain CDN host; recommend adding a Cloudflare-proxied domain for iran-cdn-rescue.")
    if sys_caps["os"] == "linux" and not sys_caps["bbr_active"]:
        warnings.append("TCP BBR is not active; enable BBR during setup for lower latency and higher throughput.")
    if 443 in ports_info and not ports_info[443]["tcp_free"]:
        warnings.append("TCP port 443 is currently bound locally; Reality/Trojan will shift to port 8443/2053 unless freed.")
    return {
        "public_ip": ip,
        "domain": domain,
        "provider_org": org or "unknown",
        "country": country,
        "provider_risk": risk_info,
        "recommended_profile": profile_key,
        "profile_details": profile,
        "recommended_protocols": list(profile["protocols"]),
        "recommended_sni": best_sni,
        "sni_scan": sni_results,
        "system": sys_caps,
        "ports": ports_info,
        "warnings": warnings,
    }
