import argparse
import concurrent.futures
import json
import pathlib
import platform
import sys
import uuid
from . import APP_NAME, AUTHOR, BRAND, __version__
from .config_gen import (
    PROTOCOL_ORDER,
    build_user_bundle,
    create_deployment_state,
    export_bundle_to_dir,
)
from .dns_raw import classify_dns_verdict, pick_local_stub, query_dns_raw, run_dns_checks
from .dpi import doh_probe, doh_wire_probe, run_cloud_checks, run_dpi_checks, run_protocol_checks, run_root_cause_checks
from .fastly import DEBIAN_POPS, pick_healthy_mirrors, probe_fastly_debian_full, run_fastly_checks
from .hosts_mgr import apply_pins, default_hosts_path, read_managed_pins, revert_pins
from .net_os import (
    detect_active_interfaces,
    detect_default_gateway,
    detect_local_dns_servers,
    get_os,
    is_admin,
    ping_burst_stats,
    pmtu_check,
    redact_ip,
    resolve_bind_target,
    supports_color,
)
from .qr import render_qr_ascii
from .server_mgr import (
    add_users,
    deploy_vps,
    export_users,
    list_users,
    remove_user,
    server_status,
    uninstall_server,
)
from .tui import Palette, render_banner, run_interactive_menu
from .vps_audit import IRAN_FILTERING_PROFILES, inspect_vps
from .wg_conf import prepare_wg_config

DNSCRYPT_CROSSPLATFORM_TOML = """listen_addresses = ['127.0.0.1:53']
server_names = ['cf1', 'cf2', 'gg1', 'gg2']
ipv4_servers = true
ipv6_servers = false
dnscrypt_servers = false
doh_servers = true
require_dnssec = false
require_nolog = false
require_nofilter = false
ignore_system_dns = true
netprobe_timeout = 0
timeout = 2500
keepalive = 5
lb_strategy = 'wp2'
cache = true
cache_size = 4096
cache_min_ttl = 60
cache_max_ttl = 600
cache_neg_min_ttl = 30
cache_neg_max_ttl = 60
bootstrap_resolvers = ['1.1.1.1:53', '8.8.8.8:53']

[static]
  [static.'cf1']
  stamp = 'sdns://AgcAAAAAAAAABzEuMS4xLjEABzEuMS4xLjEKL2Rucy1xdWVyeQ'
  [static.'cf2']
  stamp = 'sdns://AgcAAAAAAAAABzEuMC4wLjEABzEuMC4wLjEKL2Rucy1xdWVyeQ'
  [static.'gg1']
  stamp = 'sdns://AgcAAAAAAAAABzguOC44LjgABzguOC44LjgKL2Rucy1xdWVyeQ'
  [static.'gg2']
  stamp = 'sdns://AgcAAAAAAAAABzguOC40LjQABzguOC40LjQKL2Rucy1xdWVyeQ'
"""

DNSCRYPT_SYSTEMD_TOML = DNSCRYPT_CROSSPLATFORM_TOML.replace("listen_addresses = ['127.0.0.1:53']", "listen_addresses = []", 1)


def _apple_doh_mobileconfig():
    p_uuid = str(uuid.uuid4()).upper()
    s_uuid = str(uuid.uuid4()).upper()
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>DNSSettings</key>
      <dict>
        <key>DNSProtocol</key>
        <string>HTTPS</string>
        <key>ServerAddresses</key>
        <array>
          <string>1.1.1.1</string>
          <string>1.0.0.1</string>
        </array>
        <key>ServerURL</key>
        <string>https://1.1.1.1/dns-query</string>
      </dict>
      <key>PayloadDescription</key>
      <string>Bare-IP DoH bypassing domain DoH blocking</string>
      <key>PayloadDisplayName</key>
      <string>FilterNet Bare-IP DoH (1.1.1.1)</string>
      <key>PayloadIdentifier</key>
      <string>com.v7lthronyx.filternet.doh.{s_uuid}</string>
      <key>PayloadType</key>
      <string>com.apple.dnsSettings.managed</string>
      <key>PayloadUUID</key>
      <string>{s_uuid}</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
  </array>
  <key>PayloadDisplayName</key>
  <string>V7lthronyx FilterNet Bare-IP DoH</string>
  <key>PayloadIdentifier</key>
  <string>com.v7lthronyx.filternet.profile</string>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>{p_uuid}</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
"""


def _android_dns_guide():
    return "\n".join([
        "Android Encrypted DNS Guide (FilterNet):",
        "  1. Native Android Private DNS uses DoT (TCP/853), which Dec-2026 filtering blocks (0/7).",
        "  2. Use RethinkDNS / Intra / Nebulo set to Bare-IP DoH:",
        "     URL: https://9.9.9.9/dns-query  (or https://8.8.8.8/dns-query, https://94.140.14.14/dns-query, https://1.1.1.1/dns-query)",
        "  3. Avoid domain-based DoH like https://cloudflare-dns.com/dns-query until tunnel is up.",
    ]) + "\n"


def _chrome_dns_guide():
    return "\n".join([
        "Chrome / Edge / Brave Encrypted DNS Guide (FilterNet):",
        "  Settings -> Privacy & Security -> Use Secure DNS -> With Custom:",
        "  Enter: https://9.9.9.9/dns-query (fallback: https://8.8.8.8/dns-query or https://1.1.1.1/dns-query)",
        "  Windows Policy Key (PowerShell Admin):",
        "  reg add HKLM\\SOFTWARE\\Policies\\Google\\Chrome /v DnsOverHttpsMode /t REG_SZ /d secure /f",
        "  reg add HKLM\\SOFTWARE\\Policies\\Google\\Chrome /v DnsOverHttpsTemplates /t REG_SZ /d https://1.1.1.1/dns-query /f",
    ]) + "\n"


def _badge(pal, ok, ok_txt="PASS", bad_txt="FAIL"):
    return pal.green(ok_txt) if ok else pal.red(bad_txt)


def _redact_report_copy(rep):
    data = json.loads(json.dumps(rep))
    if "source_ip" in data and data["source_ip"] != "default":
        data["source_ip"] = redact_ip(data["source_ip"])
    if isinstance(data.get("gateway"), dict) and data["gateway"].get("target"):
        data["gateway"]["target"] = redact_ip(data["gateway"]["target"])
    if isinstance(data.get("root_cause"), dict) and isinstance(data["root_cause"].get("gateway"), dict) and data["root_cause"]["gateway"].get("target"):
        data["root_cause"]["gateway"]["target"] = redact_ip(data["root_cause"]["gateway"]["target"])
    if "interfaces" in data and isinstance(data["interfaces"], list):
        masked = []
        for ln in data["interfaces"]:
            parts = ln.split()
            out_p = [redact_ip(p.split("/", 1)[0]) + ("/" + p.split("/", 1)[1] if "/" in p else "") if p.count(".") == 3 else p for p in parts]
            masked.append(" ".join(out_p))
        data["interfaces"] = masked
    return data


def run_probe_suite(source_ip=None, quick=False, bind_iface=None):
    report = {
        "os": get_os(),
        "source_ip": source_ip or "default",
        "root_cause": {},
        "dns": {},
        "protocols": {},
        "dpi": {},
        "fastly": {},
        "cloud": {},
    }
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        f_rc = ex.submit(run_root_cause_checks, source_ip, bind_iface)
        f_dns = ex.submit(run_dns_checks, source_ip, bind_iface)
        f_proto = ex.submit(run_protocol_checks, source_ip, bind_iface)
        f_dpi = ex.submit(run_dpi_checks, source_ip, bind_iface)
        f_fastly = ex.submit(run_fastly_checks, source_ip, bind_iface)
        f_cloud = ex.submit(run_cloud_checks, source_ip, bind_iface) if not quick else None
        report["root_cause"] = f_rc.result()
        report["dns"] = f_dns.result()
        report["protocols"] = f_proto.result()
        report["dpi"] = f_dpi.result()
        report["fastly"] = f_fastly.result()
        if f_cloud is not None:
            report["cloud"] = f_cloud.result()
    return report


def print_probe_summary(rep, pal=None, redact=False):
    pal = pal or Palette(False)
    view = _redact_report_copy(rep) if redact else rep
    print(pal.bold(f"{APP_NAME} v{__version__} ({BRAND}) — Probe ({view['os']}, source: {view['source_ip']})"))

    rc = view.get("root_cause") or {}
    if rc:
        print(pal.cyan("\n[0] 3-Way Root Cause Attribution (Antenna/LAN vs Domestic vs Foreign vs Filtering)"))
        gw = rc.get("gateway", {})
        dp = rc.get("domestic_ping", {})
        fp = rc.get("foreign_cf_ping", {})
        print(f"  Tier 1 Gateway ({gw.get('target') or 'none'})  : loss={gw.get('loss_pct')}% p50={gw.get('p50_ms')}ms stdev={gw.get('stdev_ms')}ms")
        print(f"  Tier 2 Domestic IR         : ping loss={dp.get('loss_pct')}% | arvan={rc.get('domestic_arvan_tcp', {}).get('ok')} | aparat={rc.get('domestic_aparat_tcp', {}).get('ok')}")
        print(f"  Tier 3 Foreign Clean       : 1.1.1.1 loss={fp.get('loss_pct')}% | Hetzner TLS={rc.get('foreign_hetzner_tls', {}).get('outcome')}")
        print(f"  Attribution Verdict        : {pal.yellow(rc.get('verdict', 'UNKNOWN'))}")

    print(pal.cyan("\n[1] DNS Hijacking, Port 5353 & HTTPS RR Stripping"))
    for k, v in view["dns"].items():
        if "https_rr" in k:
            status = f"OK (HTTPS_RR={v['https_rr']})" if v["ok"] and v["https_rr"] > 0 else ("STRIPPED (HTTPS_RR=0)" if v["ok"] else v["error"])
        else:
            status = classify_dns_verdict(v)
        ok_flag = status.startswith("OK")
        rendered = pal.green(status) if ok_flag else pal.red(status)
        print(f"  {k:<26}: {rendered}")

    p = view["protocols"]
    print(pal.cyan("\n[2] Encrypted DNS, QUIC/DoQ UDP, Ports, NTP & PMTU"))
    print(f"  portquiz 443 / 853 / 51820 : {p['portquiz_443']['ok']} / {p['portquiz_853']['ok']} / {p['portquiz_51820']['ok']}")
    pq2083 = p.get("portquiz_2083", {"ok": "n/a"})
    pq8443 = p.get("portquiz_8443", {"ok": "n/a"})
    print(f"  portquiz alt 2083 / 8443   : {pq2083.get('ok')} / {pq8443.get('ok')}")
    print(f"  DoT 853 (1.1.1.1 / AdGuard): {p['dot_1111']['tls_ok']} ({p['dot_1111']['err'] or 'OK'}) / {p['dot_adguard']['tls_ok']} ({p['dot_adguard']['err'] or 'OK'})")
    doq_res = p.get("doq_adguard_853", {"ok": False, "err": "skipped"})
    h3_res = p.get("quic_cf_443", {"ok": False, "err": "skipped"})
    print(f"  DoQ 853 / HTTP3 QUIC 443   : {doq_res.get('ok')} ({doq_res.get('err') or 'OK'}) / {h3_res.get('ok')} ({h3_res.get('err') or 'OK'})")
    print(f"  DoH (bare-IP 1.1.1.1 H1/H2): {p['doh_ip_1111']['ok']} ({p['doh_ip_1111'].get('http_code') or p['doh_ip_1111'].get('err')}) / {p.get('doh_ip_1111_h2', {}).get('ok', 'n/a')}")
    if "doh_ip_8888" in p or "doh_ip_9999" in p or "doh_ip_adguard" in p:
        print(f"  DoH Alt (8.8.8.8/9.9.9.9/AG): {p.get('doh_ip_8888', {}).get('ok', 'n/a')} / {p.get('doh_ip_9999', {}).get('ok', 'n/a')} / {p.get('doh_ip_adguard', {}).get('ok', 'n/a')}")
    print(f"  DoH (domain cloudflare-dns): {p['doh_domain_cf']['ok']} ({p['doh_domain_cf'].get('http_code') or p['doh_domain_cf'].get('err')})")
    print(f"  NTP (Google / Cloudflare)  : {p['ntp_google']['ok']} / {p['ntp_cloudflare']['ok']}")
    print(f"  PMTU 1500B (1472+28)       : {p['pmtu_1500_ok']}")

    d = view["dpi"]
    print(pal.cyan("\n[3] DPI Synthetic SNI, Geo-Block Separation & Fragmentation Evasion"))
    print(f"  Synthetic 404 Hetzner/Vultr: {d['synthetic_hetzner_404']['outcome']} / {d['synthetic_vultr_404']['outcome']} (ctrl: {d['synthetic_hetzner_ctrl']['outcome']})")
    print(f"  HTTP 80 Blockpage (404)    : {d['http_nsv2_404']['block_sig'] or d['http_nsv2_404']['status'] or d['http_nsv2_404']['error']}")
    print(f"  x.com normal / ech_grease  : {d['x_normal']['outcome']} / {d['x_ech_grease']['outcome']}")
    x5 = d.get("x_rec_split_5", {"outcome": "n/a"})
    print(f"  x.com split_2b/rec2/rec5   : {d['x_split_2b']['outcome']} / {d['x_rec_split_2']['outcome']} / {x5['outcome']}")
    print(f"  DO Spaces normal / split_2b: {d['do_spaces_normal']['outcome']} / {d['do_spaces_split_2b']['outcome']}")
    print(f"  cloudflare.com TLS / HTTPS : {d['cloudflare_tls']['outcome']} / HTTP {d['cloudflare_https'].get('status') or d['cloudflare_https'].get('error')}")

    f = view["fastly"]
    print(pal.cyan("\n[4] Fastly deb.debian.org Stall Check (6 POPs · 512 KB Full GET)"))
    for key in (
        "151.101.18.132_4k",
        "151.101.18.132_20k",
        "146.75.118.132_20k",
        "151.101.130.132_20k",
        "151.101.18.132_full",
        "151.101.130.132_full",
        "151.101.66.132_full",
        "146.75.118.132_full",
        "151.101.2.132_full",
        "151.101.194.132_full",
    ):
        if key in f:
            item = f[key]
            stage = item.get("stall_stage", "range")
            print(f"  {key:<24}: rc={item['rc']} bytes={item['bytes']} ({item['mbps']} Mbps) [{stage}]")

    if view["cloud"]:
        print(pal.cyan("\n[5] Cloud & VPS Reachability"))
        for label, res in view["cloud"].items():
            ok_s = _badge(pal, res["ok"], "OK", "DROP")
            print(f"  {label:<26}: {ok_s} {res['outcome']} ({res['tls_ms'] or res['tcp_ms'] or '-'} ms)")

    tips = summarize_findings(probe_rep=view)
    print(pal.bold("\n[What This Means]"))
    for t in tips:
        print(f"  - {t}")


def summarize_findings(doc_rep=None, probe_rep=None):
    tips = []
    if doc_rep:
        ext_v = classify_dns_verdict(doc_rep["udp53_8844_probe"])
        if ext_v.startswith(("SINKHOLE", "FORCED_SAFESEARCH", "PRIVATE_HIJACK")):
            tips.append("Plain DNS is being altered by your network. Use bare-IP DoH via: filternet dns-config")
        alt_doh = [
            url for key, url in (
                ("doh_ip_9999", "9.9.9.9"),
                ("doh_ip_8888", "8.8.8.8"),
                ("doh_ip_adguard", "94.140.14.14"),
            )
            if doc_rep.get(key, {}).get("ok")
        ]
        if doc_rep["doh_ip_1111"]["ok"] and not doc_rep["doh_domain_cf"]["ok"]:
            tips.append("Domain DoH (cloudflare-dns.com) is blocked while bare-IP DoH (1.1.1.1) works.")
        elif not doc_rep["doh_ip_1111"]["ok"] and alt_doh:
            tips.append(f"Bare-IP DoH 1.1.1.1 failed on HTTP/1.1 while alternative bare-IP DoH ({', '.join(alt_doh)}) succeeded.")
        f = doc_rep["fastly"]
        full_keys = ("151.101.18.132_full", "151.101.130.132_full", "151.101.66.132_full", "146.75.118.132_full", "151.101.2.132_full", "151.101.194.132_full")
        stalled_full = [k for k in full_keys if k in f and f[k].get("stalled")]
        healthy_full = [k.replace("_full", "") for k in full_keys if k in f and not f[k].get("stalled")]
        if stalled_full and healthy_full:
            tips.append(f"Fastly node(s) stalled mid-download ({len(stalled_full)} stalled); healthy POP: {healthy_full[0]}. Fix with: filternet hosts-pin apply")
        elif stalled_full and not healthy_full:
            tips.append(f"All {len(stalled_full)} tested Fastly POPs stalled on 512 KB GET (total CDN collapse, breaking apt/pip); route apt/pip via proxy.")
        elif f["151.101.18.132_20k"]["bytes"] < 20000 and f.get("146.75.118.132_20k", {}).get("bytes", 0) >= 20000:
            tips.append("Fastly node(s) stall mid-download (5.5 KB on .18.132, breaking apt/pip). Fix with: filternet hosts-pin apply")
        if not doc_rep["pmtu_1500_ok"]:
            tips.append("1500B unfragmented packets failed (normal inside a VPN tunnel; set WireGuard MTU = 1280).")

    if probe_rep:
        rc = probe_rep.get("root_cause") or {}
        if rc.get("verdict") == "ANTENNA_OR_LOCAL_LINK_ISSUE":
            tips.append("High packet loss on Tier 1 local gateway detected: check Wi-Fi/LTE antenna signal or Ethernet cable first.")
        elif rc.get("verdict") == "ISP_CORE_FILTERING_CONFIRMED":
            tips.append("Gateway & domestic IR hosts are clean while foreign censored targets reset: ISP core filtering (not your antenna/router).")
        dns = probe_rep["dns"]
        hijacked = any(
            classify_dns_verdict(dns[k]).startswith(("SINKHOLE", "FORCED_SAFESEARCH", "PRIVATE_HIJACK"))
            for k in ("udp53_8844_x", "udp53_8844_google", "udp5353_opendns_x", "tcp5353_opendns_x")
            if k in dns
        )
        if hijacked:
            tips.append("Plain DNS is returning fake/filtered IPs (even on port 5353). Use IP-only DoH via: filternet dns-config")
            t53 = dns.get("tcp53_1111_x")
            if t53 and classify_dns_verdict(t53).startswith("OK"):
                tips.append("DNS over TCP/53 (1.1.1.1) returned clean unspoofed replies while UDP/53 was forged.")
        p = probe_rep["protocols"]
        alt_doh = [
            url for key, url in (
                ("doh_ip_9999", "9.9.9.9"),
                ("doh_ip_8888", "8.8.8.8"),
                ("doh_ip_adguard", "94.140.14.14"),
            )
            if p.get(key, {}).get("ok")
        ]
        if p["doh_ip_1111"]["ok"] and not p["doh_domain_cf"]["ok"]:
            tips.append("Domain-based encrypted DNS is blocked while bare-IP DoH (1.1.1.1) works cleanly.")
        elif not p["doh_ip_1111"]["ok"] and p.get("doh_ip_1111_h2", {}).get("ok"):
            tips.append(f"Cloudflare bare-IP DoH (1.1.1.1) failed over HTTP/1.1 while HTTP/2 succeeded; prefer {', '.join(alt_doh) or 'HTTP/2 clients'}.")
        elif not p["doh_ip_1111"]["ok"] and alt_doh:
            tips.append(f"Cloudflare bare-IP DoH (1.1.1.1) failed while alternative bare-IP DoH ({', '.join(alt_doh)}) succeeded.")
        if p.get("portquiz_443", {}).get("ok") and (
            (p.get("portquiz_8443") and not p["portquiz_8443"].get("ok"))
            or (p.get("portquiz_2083") and not p["portquiz_2083"].get("ok"))
            or (p.get("portquiz_51820") and not p["portquiz_51820"].get("ok"))
        ):
            tips.append("TCP/443 is open while alternate HTTPS/VPN ports (8443/2083/51820) are blocked; run tunnels on TCP/443.")
        if p.get("quic_cf_443") and not p["quic_cf_443"].get("ok") and not p.get("doq_adguard_853", {}).get("ok") and p.get("portquiz_443", {}).get("ok"):
            tips.append("QUIC/DoQ UDP traffic (ports 443 & 853) is dropped while TCP/443 is open; prefer TCP Reality/XHTTP with TLS Fragment over UDP VPN.")
        d = probe_rep["dpi"]
        if any(isinstance(v, dict) and str(v.get("outcome", "")).startswith("RAW_HTTP_") for v in d.values()):
            tips.append("DPI middlebox is injecting inline HTTP 302 redirects directly inside TLS/443 streams; use split_2b (tlshello,2-10,1-3) or TCP Reality.")
        if not d["x_normal"]["ok"] and d["x_split_2b"]["ok"]:
            tips.append("Your ISP blocks sites by reading the domain name (SNI), and 2-byte splitting (split_2b) bypasses it.")
        elif not d["x_normal"]["ok"] and (d.get("x_rec_split_2", {}).get("ok") or d.get("x_rec_split_5", {}).get("ok")):
            tips.append("Your ISP blocks sites by reading the domain name (SNI); TLS record fragmentation (rec_split_2/5) bypasses it.")
        if not d["synthetic_hetzner_404"]["ok"] and d["synthetic_hetzner_ctrl"]["ok"]:
            tips.append("Confirmed mid-path keyword filtering: even non-existent domains sent to a clean server were cut.")
        f = probe_rep["fastly"]
        full_keys = ("151.101.18.132_full", "151.101.130.132_full", "151.101.66.132_full", "146.75.118.132_full", "151.101.2.132_full", "151.101.194.132_full")
        stalled_full = [k for k in full_keys if k in f and f[k].get("stalled")]
        healthy_full = [k.replace("_full", "") for k in full_keys if k in f and not f[k].get("stalled")]
        if stalled_full and not healthy_full:
            tips.append(f"All {len(stalled_full)} tested Fastly POPs stalled on 512 KB GET ({', '.join(stalled_full)}); route apt/pip through proxy.")
        elif stalled_full:
            tips.append(f"Fastly POP stalls detected on full GET ({', '.join(stalled_full)}); healthy POP: {healthy_full[0]}. Fix apt/pip with: filternet hosts-pin apply")
        elif f["151.101.18.132_20k"]["bytes"] < 20000 and f["146.75.118.132_20k"]["bytes"] >= 20000:
            tips.append("Fastly node 151.101.18.132 stalled above ~5.5 KB. Fix downloads/updates with: filternet hosts-pin apply")
        c = probe_rep.get("cloud") or {}
        if c:
            ok_good = c.get("Hetzner-FSN1", {}).get("ok") or c.get("Vultr-FRA", {}).get("ok")
            bad_vps = [k for k in ("Linode-Akamai", "DO-FRA-Spaces", "OVH-Proof") if k in c and not c[k].get("ok")]
            if ok_good and bad_vps:
                tips.append(f"Cloud routing drops detected ({', '.join(bad_vps)}); Vultr/clean-peered POPs or CDN rescue mode recommended.")

    if not tips:
        tips.append("No active filtering or Fastly download stalls detected on this connection.")
    return tips


def run_doctor(source_ip=None, bind_iface=None):
    stub = pick_local_stub()
    gw = detect_default_gateway()
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        f_stub = ex.submit(query_dns_raw, stub, "x.com", 1, 53, "udp", None if stub.startswith("127.") else source_ip, 2.0, None if stub.startswith("127.") else bind_iface)
        f_ext = ex.submit(query_dns_raw, "8.8.4.4", "x.com", 1, 53, "udp", source_ip, 2.0, bind_iface)
        f_doh_ip = ex.submit(doh_probe, "1.1.1.1", "1.1.1.1", source_ip, 4.0, bind_iface)
        f_doh_8888 = ex.submit(doh_wire_probe, "8.8.8.8", source_ip, 4.0, bind_iface, False)
        f_doh_9999 = ex.submit(doh_wire_probe, "9.9.9.9", source_ip, 4.0, bind_iface, True)
        f_doh_ag = ex.submit(doh_wire_probe, "94.140.14.14", source_ip, 4.0, bind_iface, False)
        f_doh_dom = ex.submit(doh_probe, "104.16.248.249", "cloudflare-dns.com", source_ip, 4.0, bind_iface)
        f_fastly = ex.submit(run_fastly_checks, source_ip, bind_iface)
        f_pmtu = ex.submit(pmtu_check, "1.1.1.1", 1472, source_ip, bind_iface)
        f_gw = ex.submit(ping_burst_stats, gw, 4, 1.0, source_ip, bind_iface) if gw else None
    return {
        "os": get_os(),
        "platform": platform.platform(),
        "admin": is_admin(),
        "gateway": f_gw.result() if f_gw else {"target": None, "ok": False, "loss_pct": None},
        "interfaces": detect_active_interfaces(),
        "configured_dns": detect_local_dns_servers(),
        "local_stub": stub,
        "local_stub_probe": f_stub.result(),
        "udp53_8844_probe": f_ext.result(),
        "doh_ip_1111": f_doh_ip.result(),
        "doh_ip_8888": f_doh_8888.result(),
        "doh_ip_9999": f_doh_9999.result(),
        "doh_ip_adguard": f_doh_ag.result(),
        "doh_domain_cf": f_doh_dom.result(),
        "fastly": f_fastly.result(),
        "hosts_path": str(default_hosts_path()),
        "hosts_pins": read_managed_pins(),
        "pmtu_1500_ok": f_pmtu.result(),
    }


def cmd_probe(args):
    src_ip, bind_iface = resolve_bind_target(args.interface)
    rep = run_probe_suite(source_ip=src_ip, quick=args.quick, bind_iface=bind_iface)
    pal = Palette(supports_color(no_color=getattr(args, "no_color", False)))
    redact = getattr(args, "redact", False)
    if args.json:
        out = _redact_report_copy(rep) if redact else rep
        print(json.dumps(out, indent=2, ensure_ascii=False))
    else:
        print_probe_summary(rep, pal=pal, redact=redact)
    return 0


def cmd_doctor(args):
    src_ip, bind_iface = resolve_bind_target(args.interface)
    doc = run_doctor(source_ip=src_ip, bind_iface=bind_iface)
    redact = getattr(args, "redact", False)
    view = _redact_report_copy(doc) if redact else doc
    if args.json:
        print(json.dumps(view, indent=2, ensure_ascii=False))
        return 0
    pal = Palette(supports_color(no_color=getattr(args, "no_color", False)))
    print(pal.bold(f"{APP_NAME} v{__version__} ({BRAND}) — Doctor"))
    print(f"OS / Admin       : {view['os']} ({view['platform']}) | admin={view['admin']}")
    gw = view.get("gateway", {})
    print(f"Gateway LAN      : {gw.get('target') or 'n/a'} (loss={gw.get('loss_pct')}% p50={gw.get('p50_ms')}ms)")
    print(f"Configured DNS   : {', '.join(view['configured_dns']) or 'none detected'}")
    print(f"Local Stub ({view['local_stub']}): {classify_dns_verdict(view['local_stub_probe'])}")
    print(f"UDP/53 @8.8.4.4  : {classify_dns_verdict(view['udp53_8844_probe'])}")
    print(f"DoH IP / Domain  : 1.1.1.1={view['doh_ip_1111']['ok']} | 8.8.8.8={view.get('doh_ip_8888', {}).get('ok', 'n/a')} | 9.9.9.9={view.get('doh_ip_9999', {}).get('ok', 'n/a')} | AG={view.get('doh_ip_adguard', {}).get('ok', 'n/a')} | cf-dom={view['doh_domain_cf']['ok']}")
    print(f"PMTU 1500B       : {view['pmtu_1500_ok']}")
    print(f"Hosts Pins       : {view['hosts_pins'] or 'none'} ({view['hosts_path']})")
    f = view["fastly"]
    parts = []
    for k, lbl in (("151.101.18.132_full", ".18"), ("151.101.130.132_full", ".130"), ("151.101.66.132_full", ".66"), ("146.75.118.132_full", ".146"), ("151.101.2.132_full", ".2"), ("151.101.194.132_full", ".194")):
        it = f.get(k)
        if it:
            parts.append(f"{lbl}={it['bytes']}B ({it.get('stall_stage', '-')})")
    print("Fastly Full GET  : " + " | ".join(parts))
    if view["interfaces"]:
        print("Interfaces:")
        for line in view["interfaces"][:10]:
            print(f"  {line}")
    print(pal.bold("\n[What This Means]"))
    for t in summarize_findings(doc_rep=view):
        print(f"  - {t}")
    return 0


def cmd_hosts_pin(args):
    if args.action == "status":
        print(f"Hosts file: {default_hosts_path()}")
        pins = read_managed_pins()
        print("Active pins:", pins if pins else "None")
        for ip in DEBIAN_POPS:
            res = probe_fastly_debian_full(ip)
            tag = "HEALTHY" if (res["rc"] == 0 and not res["stalled"]) else f"STALL ({res['stall_stage']})"
            print(f"  {ip:<16} -> HTTP {res['http_code']}, {res['bytes']} bytes ({tag})")
        return 0
    if args.action == "apply":
        if not is_admin():
            raise SystemExit("Administrator / root privileges required to update hosts file.")
        mappings = pick_healthy_mirrors()
        if not mappings:
            raise SystemExit("No healthy deb.debian.org Fastly POP completed the full-file test.")
        res = apply_pins(mappings, install_apt_ipv4=not args.no_apt_ipv4)
        print(f"Applied Fastly pins to {res['hosts_path']}:")
        for host, ip in mappings.items():
            print(f"  {host} -> {ip}")
        return 0
    if args.action == "revert":
        if not is_admin():
            raise SystemExit("Administrator / root privileges required to update hosts file.")
        res = revert_pins()
        print(f"Removed {res['removed']} pin(s) from {res['hosts_path']}.")
        return 0
    return 1


def cmd_wg_prepare(args):
    in_path = pathlib.Path(args.input_conf).expanduser()
    if not in_path.is_file():
        raise SystemExit(f"Config not found: {in_path}")
    text = in_path.read_text(encoding="utf-8", errors="replace")
    res = prepare_wg_config(
        text,
        mtu=args.mtu,
        keepalive=args.keepalive,
        drop_dns=not args.keep_dns,
        custom_dns=args.dns,
    )
    if args.output:
        out_path = pathlib.Path(args.output).expanduser()
        out_path.write_text(res["text"], encoding="utf-8")
        print(f"Wrote optimized WireGuard config to {out_path}")
        if res["resolved_ips"]:
            print(f"Resolved {res['endpoint_host']} via bare-IP DoH -> {', '.join(res['resolved_ips'])}")
    else:
        sys.stdout.write(res["text"])
    return 0


def cmd_dns_config(args):
    target = args.target
    if target == "auto":
        target = "systemd" if get_os() == "linux" else "crossplatform"
    if target == "apple":
        content = _apple_doh_mobileconfig()
    elif target == "android":
        content = _android_dns_guide()
    elif target == "chrome":
        content = _chrome_dns_guide()
    elif target == "systemd":
        content = DNSCRYPT_SYSTEMD_TOML
    else:
        content = DNSCRYPT_CROSSPLATFORM_TOML
    if args.output:
        out_path = pathlib.Path(args.output).expanduser()
        out_path.write_text(content, encoding="utf-8")
        print(f"Wrote {target} encrypted DNS output to {out_path}")
    else:
        sys.stdout.write(content)
    return 0


def cmd_gen(args):
    pal = Palette(supports_color(no_color=getattr(args, "no_color", False)))
    redact = getattr(args, "redact", False)
    sni = args.sni
    if not sni and args.scan_sni:
        aud = inspect_vps(public_ip=args.ip, domain=args.domain, scan_snis=True, lookup_asn=False, check_ports=False, profile_override=args.profile)
        sni = aud["recommended_sni"]
    state = create_deployment_state(
        server_ip=args.ip,
        domain=args.domain,
        sni=sni,
        protocols=args.protocols,
        profile=args.profile,
        users=args.users,
        count=args.count,
        prefix=args.prefix,
    )
    written = export_bundle_to_dir(state, args.output) if args.output else []
    if args.json:
        bundles = [build_user_bundle(state, u) for u in state["users"]]
        payload = {"state": state, "bundles": bundles, "written": written}
        if redact:
            payload = json.loads(json.dumps(payload).replace(args.ip, redact_ip(args.ip)))
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0
    disp_ip = redact_ip(args.ip) if redact else args.ip
    print(pal.bold(f"{APP_NAME} v{__version__} ({BRAND}) — Multi-Protocol Generator"))
    print(f"  Server   : {disp_ip} (SNI: {state['sni']} | Profile: {state['profile']})")
    print(f"  Ports    : {state['ports']}")
    print(f"  Users    : {len(state['users'])} ({', '.join(u['name'] for u in state['users'][:8])}{'...' if len(state['users']) > 8 else ''})")
    if written:
        print(f"  Exported : {args.output} ({len(written)} files)")
    for u in state["users"]:
        b = build_user_bundle(state, u)
        print(pal.cyan(f"\n[{u['name']}]"))
        for p, uri in b["uris"].items():
            shown = uri.replace(args.ip, disp_ip) if redact else uri
            print(f"  {p:<22}: {shown}")
        if args.qr and state["protocols"]:
            p0 = state["protocols"][0]
            print(render_qr_ascii(b["uris"][p0], invert=True, ansi=pal.enabled))
    return 0


def cmd_server(args):
    pal = Palette(supports_color(no_color=getattr(args, "no_color", False)))
    redact = getattr(args, "redact", False)
    scmd = args.server_cmd
    if scmd == "audit":
        res = inspect_vps(
            public_ip=args.ip,
            domain=args.domain,
            provider=args.provider,
            scan_snis=not args.no_sni_scan,
            lookup_asn=not bool(args.ip),
            check_ports=True,
            profile_override=args.profile,
        )
        if args.json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0
        disp_ip = redact_ip(res["public_ip"]) if redact else res["public_ip"]
        print(pal.bold(f"{APP_NAME} v{__version__} — VPS Censorship & Stack Audit"))
        print(f"  Public IP     : {disp_ip} | Org: {res['provider_org']}")
        print(f"  Risk Level    : {res['provider_risk']['risk'].upper()} — {res['provider_risk']['reason']}")
        print(f"  Rec Profile   : {pal.cyan(res['recommended_profile'])} ({res['profile_details']['title']})")
        print(f"  Rec Protocols : {', '.join(res['recommended_protocols'])}")
        print(f"  Rec SNI       : {res['recommended_sni']}")
        print(f"  System / BBR  : {res['system']['os']}/{res['system']['arch']} | bbr={res['system']['bbr_active']}")
        for w in res["warnings"]:
            print(pal.yellow(f"  Warning       : {w}"))
        return 0
    if scmd == "deploy":
        res = deploy_vps(
            server_ip=args.ip,
            domain=args.domain,
            sni=args.sni,
            protocols=args.protocols,
            profile=args.profile,
            users=args.users,
            count=args.count,
            prefix=args.prefix,
            state_dir=args.state_dir,
            dry_run=args.dry_run,
            provider=args.provider,
        )
        if args.json:
            out = res
            if redact and res["state"]["server_ip"]:
                raw_s = json.dumps(res).replace(res["state"]["server_ip"], redact_ip(res["state"]["server_ip"]))
                out = json.loads(raw_s)
            print(json.dumps(out, indent=2, ensure_ascii=False))
            return 0
        st = res["state"]
        disp_ip = redact_ip(st["server_ip"]) if redact else st["server_ip"]
        print(pal.bold(f"{APP_NAME} v{__version__} — Adaptive VPS Deployment ({'DRY-RUN' if res['dry_run'] else 'LIVE'})"))
        print(f"  Server / Profile : {disp_ip} | {st['profile']} | SNI: {st['sni']}")
        print(f"  Active Ports     : {st['ports']}")
        print(f"  State Directory  : {res['sync']['state_dir']}")
        print(f"  Users Created    : {', '.join(u['name'] for u in st['users'])}")
        if st["users"]:
            b0 = build_user_bundle(st, st["users"][0])
            print(pal.cyan(f"\n[{st['users'][0]['name']} Sample URIs]"))
            for p, uri in b0["uris"].items():
                shown = uri.replace(st["server_ip"], disp_ip) if redact else uri
                print(f"  {p:<22}: {shown}")
            if args.qr and st["protocols"]:
                print(render_qr_ascii(b0["uris"][st["protocols"][0]], invert=True, ansi=pal.enabled))
        return 0
    if scmd == "add-user":
        res = add_users(usernames=args.users, count=args.count, prefix=args.prefix, state_dir=args.state_dir, dry_run=args.dry_run)
        if args.json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0
        print(pal.green(f"Added user(s): {', '.join(res['added']) or 'none (duplicate names)'}"))
        for b in res["bundles"]:
            print(pal.cyan(f"[{b['user']}]"))
            for p, uri in b["uris"].items():
                print(f"  {p:<22}: {uri}")
        return 0
    if scmd == "remove-user":
        res = remove_user(args.username, state_dir=args.state_dir, dry_run=args.dry_run)
        if args.json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0
        print("Removed." if res["removed"] else f"User not found: {args.username}")
        return 0 if res["removed"] else 1
    if scmd == "list":
        res = list_users(state_dir=args.state_dir)
        if redact and res["server_ip"]:
            res["server_ip"] = redact_ip(res["server_ip"])
        if args.json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0
        print(f"Server: {res['server_ip']} | Profile: {res['profile']} | Ports: {res['ports']}")
        print("Users :", ", ".join(res["users"]))
        return 0
    if scmd == "export":
        bundles = export_users(username=args.user, state_dir=args.state_dir)
        if args.json:
            print(json.dumps(bundles, indent=2, ensure_ascii=False))
            return 0
        for b in bundles:
            print(pal.cyan(f"[{b['user']}]"))
            print(b["subscription_txt"], end="")
            if args.qr and b["uris"]:
                first_uri = next(iter(b["uris"].values()))
                print(render_qr_ascii(first_uri, invert=True, ansi=pal.enabled))
        return 0
    if scmd == "status":
        st = server_status(state_dir=args.state_dir)
        if redact and st.get("server_ip"):
            st["server_ip"] = redact_ip(st["server_ip"])
        if args.json:
            print(json.dumps(st, indent=2, ensure_ascii=False))
            return 0
        if not st["deployed"]:
            print(f"Not deployed at {st['state_dir']}")
            return 1
        print(f"Server: {st['server_ip']} | Profile: {st['profile']} | Users: {st['user_count']}")
        print(f"Services: {st['services']}")
        return 0
    if scmd == "uninstall":
        res = uninstall_server(state_dir=args.state_dir, dry_run=args.dry_run)
        print(f"Uninstalled server state at {res['state_dir']} (dry_run={res['dry_run']}).")
        return 0
    return 1


def _run_menu_cli(args):
    def _act_probe(iface=None, redact=False, lang_pal=None):
        src_ip, bind_iface = resolve_bind_target(iface)
        rep = run_probe_suite(source_ip=src_ip, quick=False, bind_iface=bind_iface)
        print_probe_summary(rep, pal=lang_pal, redact=redact)

    def _act_vps(domain=None, count=1, profile=None, dry_run=False, redact=False):
        ns = argparse.Namespace(
            server_cmd="deploy",
            ip=None,
            domain=domain,
            sni=None,
            protocols=None,
            profile=profile,
            users=None,
            count=count,
            prefix="user",
            state_dir=None,
            dry_run=dry_run,
            provider=None,
            qr=True,
            json=False,
            no_color=getattr(args, "no_color", False),
            redact=redact,
        )
        cmd_server(ns)

    def _act_hosts(dry_run=True):
        ns = argparse.Namespace(action="status" if dry_run else "apply", no_apt_ipv4=False)
        cmd_hosts_pin(ns)

    def _act_dns(target="crossplatform"):
        ns = argparse.Namespace(target=target, output=None)
        cmd_dns_config(ns)

    def _act_wg(inp, outp):
        ns = argparse.Namespace(input_conf=inp, output=outp, mtu=1280, keepalive=25, keep_dns=False, dns=None)
        cmd_wg_prepare(ns)

    return run_interactive_menu(
        actions={
            "probe": _act_probe,
            "vps_deploy": _act_vps,
            "hosts_pin": _act_hosts,
            "dns_config": _act_dns,
            "wg_prepare": _act_wg,
        },
        lang=getattr(args, "lang", "en"),
        no_color=getattr(args, "no_color", False),
        redact=getattr(args, "redact", False),
    )


def _add_global_flags(subp):
    subp.add_argument("--lang", choices=["en", "fa"], default=argparse.SUPPRESS, help="UI language")
    subp.add_argument("--no-color", action="store_true", default=argparse.SUPPRESS, help="Disable ANSI colors")
    subp.add_argument("--redact", action="store_true", default=argparse.SUPPRESS, help="Mask public IPs in output")


def build_parser():
    p = argparse.ArgumentParser(prog="filternet", description=f"{APP_NAME} v{__version__} ({BRAND}) by {AUTHOR} — Cross-platform ISP filtering diagnostics & adaptive VPN deploy")
    p.add_argument("--lang", choices=["en", "fa"], default="en", help="UI language (en / fa)")
    p.add_argument("--no-color", action="store_true", help="Disable ANSI terminal colors")
    p.add_argument("--redact", action="store_true", help="Mask public IPs for privacy")
    sub = p.add_subparsers(dest="cmd")

    pm = sub.add_parser("menu", help="Launch beginner-friendly bilingual interactive wizard")
    _add_global_flags(pm)

    pp = sub.add_parser("probe", help="Run 3-way root-cause, DNS, DoQ/QUIC, DPI, Fastly full-GET, PMTU & cloud probes")
    pp.add_argument("-i", "--interface", help="Source interface name or IPv4 address")
    pp.add_argument("--quick", action="store_true", help="Skip cloud VPS probes")
    pp.add_argument("--json", action="store_true", help="Output JSON")
    _add_global_flags(pp)

    pd = sub.add_parser("doctor", help="Cross-platform read-only network & DNS diagnostics")
    pd.add_argument("-i", "--interface", help="Source interface name or IPv4 address")
    pd.add_argument("--json", action="store_true", help="Output JSON")
    _add_global_flags(pd)

    pg = sub.add_parser("gen", help="Generate multi-user multi-protocol VPN bundles (11 protocols + Fragment + QR)")
    pg.add_argument("--ip", required=True, help="VPS public IPv4/IPv6")
    pg.add_argument("--domain", help="Optional CDN / TLS domain")
    pg.add_argument("--sni", help="Reality/TLS camouflage SNI")
    pg.add_argument("--scan-sni", action="store_true", help="Actively benchmark clean TLS 1.3 + h2 SNI")
    pg.add_argument("--profile", choices=list(IRAN_FILTERING_PROFILES.keys()), default="iran-strict-2026")
    pg.add_argument("--protocols", help="Comma-separated protocol list or 'all'")
    pg.add_argument("--count", type=int, default=1, help="Number of user bundles to generate")
    pg.add_argument("--users", help="Comma-separated usernames")
    pg.add_argument("--prefix", default="user", help="Username prefix when using --count")
    pg.add_argument("-o", "--output", help="Directory to export server/client configs")
    pg.add_argument("--qr", action="store_true", help="Print terminal QR code")
    pg.add_argument("--json", action="store_true", help="Output JSON")
    _add_global_flags(pg)

    ps = sub.add_parser("server", help="One-command VPS auditor, adaptive deployer & multi-user manager")
    ps_sub = ps.add_subparsers(dest="server_cmd", required=True)

    psa = ps_sub.add_parser("audit", help="Inspect VPS risk, BBR, ports, and live TLS 1.3 h2 SNIs")
    psa.add_argument("--ip", help="Override VPS IP")
    psa.add_argument("--domain", help="CDN/TLS domain")
    psa.add_argument("--provider", help="Provider / ASN override")
    psa.add_argument("--profile", choices=list(IRAN_FILTERING_PROFILES.keys()))
    psa.add_argument("--no-sni-scan", action="store_true")
    psa.add_argument("--json", action="store_true")
    _add_global_flags(psa)

    psd = ps_sub.add_parser("deploy", help="Audit & deploy adaptive multi-protocol VPN stack on Linux VPS")
    psd.add_argument("--ip", help="Override public IP")
    psd.add_argument("--domain", help="Optional CDN / TLS domain")
    psd.add_argument("--sni", help="Reality/TLS SNI override")
    psd.add_argument("--provider", help="Provider hint")
    psd.add_argument("--profile", choices=list(IRAN_FILTERING_PROFILES.keys()))
    psd.add_argument("--protocols", help="Comma-separated protocols or 'all'")
    psd.add_argument("--count", type=int, default=1)
    psd.add_argument("--users", help="Comma-separated usernames")
    psd.add_argument("--prefix", default="user")
    psd.add_argument("--state-dir", help="State/config output root")
    psd.add_argument("--dry-run", action="store_true")
    psd.add_argument("--qr", action="store_true")
    psd.add_argument("--json", action="store_true")
    _add_global_flags(psd)

    psau = ps_sub.add_parser("add-user", help="Add one or more users to deployed server")
    psau.add_argument("--users", help="Comma-separated usernames")
    psau.add_argument("--count", type=int, help="Add N numbered users")
    psau.add_argument("--prefix", default="user")
    psau.add_argument("--state-dir")
    psau.add_argument("--dry-run", action="store_true")
    psau.add_argument("--json", action="store_true")
    _add_global_flags(psau)

    psru = ps_sub.add_parser("remove-user", help="Revoke and remove a user")
    psru.add_argument("username")
    psru.add_argument("--state-dir")
    psru.add_argument("--dry-run", action="store_true")
    psru.add_argument("--json", action="store_true")
    _add_global_flags(psru)

    psl = ps_sub.add_parser("list", help="List deployed protocols, ports and users")
    psl.add_argument("--state-dir")
    psl.add_argument("--json", action="store_true")
    _add_global_flags(psl)

    pse = ps_sub.add_parser("export", help="Export URIs and QR codes for existing user(s)")
    pse.add_argument("--user")
    pse.add_argument("--state-dir")
    pse.add_argument("--qr", action="store_true")
    pse.add_argument("--json", action="store_true")
    _add_global_flags(pse)

    pss = ps_sub.add_parser("status", help="Show deployed VPS services and user count")
    pss.add_argument("--state-dir")
    pss.add_argument("--json", action="store_true")
    _add_global_flags(pss)

    psun = ps_sub.add_parser("uninstall", help="Stop services and remove FilterNet server state")
    psun.add_argument("--state-dir")
    psun.add_argument("--dry-run", action="store_true")
    _add_global_flags(psun)

    ph = sub.add_parser("hosts-pin", help="Pin healthy Fastly POPs in system hosts file")
    ph.add_argument("action", choices=["status", "apply", "revert"])
    ph.add_argument("--no-apt-ipv4", action="store_true", help="Skip Linux APT IPv4 config")

    pw = sub.add_parser("wg-prepare", help="Optimize any WireGuard .conf (MTU 1280, Keepalive 25, DoH Endpoint)")
    pw.add_argument("input_conf", help="Input WireGuard .conf file")
    pw.add_argument("-o", "--output", help="Output .conf file path (prints to stdout if omitted)")
    pw.add_argument("--mtu", type=int, default=1280)
    pw.add_argument("--keepalive", type=int, default=25)
    pw.add_argument("--keep-dns", action="store_true")
    pw.add_argument("--dns", help="Explicit DNS IP to set under [Interface]")

    pc = sub.add_parser("dns-config", help="Generate IP-only DoH configs for Linux, macOS, Windows, iOS & Android")
    pc.add_argument("--target", choices=["auto", "crossplatform", "systemd", "apple", "android", "chrome"], default="auto")
    pc.add_argument("-o", "--output", help="Output file path")
    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.cmd == "menu":
        return _run_menu_cli(args)
    if args.cmd is None:
        if sys.stdin.isatty() and sys.stdout.isatty():
            return _run_menu_cli(args)
        args = parser.parse_args(["doctor"])
    if args.cmd == "probe":
        return cmd_probe(args)
    if args.cmd == "doctor":
        return cmd_doctor(args)
    if args.cmd == "gen":
        return cmd_gen(args)
    if args.cmd == "server":
        return cmd_server(args)
    if args.cmd == "hosts-pin":
        return cmd_hosts_pin(args)
    if args.cmd == "wg-prepare":
        return cmd_wg_prepare(args)
    if args.cmd == "dns-config":
        return cmd_dns_config(args)
    parser.print_help()
    return 1
