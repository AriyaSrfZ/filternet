# FilterNet v2.0 (فیلترنت)

**Bilingual ISP Censorship Diagnostics, Adaptive Iran VPS Auto-Deployer & Multi-Protocol Config Suite (`11` Protocols, Any User Count, TLS Fragment, QR)**

**نسخه ۲.۰ ابزار فیلترنت: عیب‌یابی دقیق اینترنت، ممیزی خودکار سرور و استقرار تطبیقی کانفیگ ضدفیلتر برای همه سیستم‌عامل‌ها**

Built by **Aiden Azad** — **[V7lthronyx](https://github.com/v7lthronyx1)**

> **[English Guide](#english)** · **[راهنمای کامل فارسی](#persian)** · **[Beginner Guide (EN)](docs/BEGINNERS_GUIDE_EN.md)** · **[راهنمای ساده فارسی (FA)](docs/BEGINNERS_GUIDE_FA.md)** · **[Cross-Platform Setup](docs/CROSS_PLATFORM_GUIDE.md)** · **[Dedicated Persian Page (README_FA.md)](README_FA.md)**

---

<a id="english"></a>

## English Guide

### What Is New in FilterNet v2.0.0?

1. **Zero-Stress Cross-Platform Interactive Menu (`filternet` / `filternet menu`):**
   Just run `filternet` on Windows, macOS, Linux, or Android/Termux. Switch live between **English & Persian (`--lang fa|en`)** and mask public IPs (`--redact`) for safe sharing.
2. **One-Command Installers (No External `pip` Dependencies):**
   Pure Python `3.9+` standard library implementation of RFC 7748 X25519 keygen, ISO QR matrix rendering, and RFC 9001 QUIC Initial probes — works on every OS without heavy packages.
3. **One-Command Adaptive Iran VPS Setup (`scripts/vps-setup.sh` / `filternet server deploy`):**
   Audits your VPS IP & ASN risk against real Dec-2026 Iran filtering telemetry, actively scans 16 clean TLS `1.3` + `h2` SNIs, enables TCP BBR, opens firewall ports, installs engines, and deploys multi-user services.
4. **All `11` Protocols + Any User Count + Client Anti-DPI Tweaks (`filternet gen`):**
   - `vless-reality-vision`, `vless-reality-xhttp`, `vless-reality-grpc`, `vless-ws-cdn`, `vless-xhttp-cdn`, `vmess-ws`, `trojan-tls`, `ss2022`, `hysteria2`, `tuic`, `wireguard`
   - Outputs Share URIs, Base64 subscriptions, **Xray Client JSON (with TLS `fragment` `dialerProxy`, bare-IP DoH `1.1.1.1`, and `geosite:ir` direct routing)**, **Sing-box JSON**, **Clash Meta YAML**, **WireGuard `.conf`**, and scannable **terminal Unicode QR codes**.
5. **Upgraded Dec-2026 Audit V4-LAN Diagnostics:**
   Adds **3-Way Root-Cause Attribution** (separating LAN/antenna vs domestic IR vs core ISP filtering), native UDP **DoQ (`853`) & HTTP/3 QUIC (`443`) probes**, `rec_split_5` evasion, and **full-file `Range`-less Fastly stall detection** catching `.130.132` & `.66.132` ~41 KB stalls alongside `.18.132` `5.5 KB`.

![FilterNet v2.0 Interactive Menu in Kali Linux](docs/images/01_filternet_overview.png)

### Real Dec-2026 Filtering Findings (`eth0` behind VPN on `AS197207`)

![Live FilterNet Probe Showing Dec-2026 Filtering](docs/images/02_how_filtering_breaks_things.png)

| What Breaks | Dec-2026 Empirical Finding | Built-in FilterNet v2.0 Fix |
| :--- | :--- | :--- |
| **Is it my antenna/modem or filtering?** | Tier 1 LAN `0.0%` loss (`0.59 ms`), Tier 2 IR domestic `15/15` OK (`32.61 Mbps`), Vultr-AMS `18.19 Mbps` clean vs VPN `16.7%–23.3%` loss | `filternet probe` 3-Way Attribution (`ISP_CORE_FILTERING_CONFIRMED`) |
| **Sites & DNS fail everywhere** | Forged PCAP DNS surged `102 -> 176` (`+72.5%`) on `53` & `5353`; `HTTPS RR` stripped (`22 -> 8`); `DoT 0/7`, `DoH-Dom 0/5`, `DoQ 0/2`, `HTTP/3 0/6` (`42 out / 0 in`) | `filternet dns-config --target apple|android|chrome|crossplatform|systemd` (Bare-IP `1.1.1.1` DoH) |
| **`apt` / `pip` freeze mid-download** | **Expanded to `3 / 4` Fastly POPs**: `.18.132` (`5.5 KB`, `75` retrans) + **`.130.132` & `.66.132` stall at `~41 KB` on full GET**; only `146.75.118.132` clean (`1.71 Mbps`) | `sudo filternet hosts-pin apply` (verifies full GET before pinning) |
| **DPI cuts connections at 51 ms** | `143` forged `TCP RST`s (`86.7%` `TTL=60`, `51.03 ms` vs `145.73 ms`, `p=3.51e-40`); `ECH GREASE = 0/18`, `rec_split_2/5 = 11/18` | Adaptive profiles with TLS Fragment (`tlshello`, `10-30`, `1-5`) + Reality `Vision` & `XHTTP` |
| **Some VPS IPs lag or drop completely** | `21/59` (`35.6%`) failed (`Linode 5/6`, `DO 6/7`, `OVH 4/5`); Hop-30 `10.71.111.x` loops to `7,628 ms` & `62.5%–75.0%` loss | `filternet server audit` flags high-risk ASNs & picks `iran-cdn-rescue` |

![Adaptive VPS Audit and Multi-Protocol Deploy Preview](docs/images/03_tools_and_fixes_preview.png)

### One-Command Quick Start (All Platforms & VPS)

![Multi-User Multi-Protocol Config Generator with Terminal QR](docs/images/04_cross_platform_quickstart.png)

**Windows 10/11 (PowerShell):**
```powershell
irm https://raw.githubusercontent.com/v7lthronyx1/filternet/main/install.ps1 | iex
filternet
```

**macOS, Linux & Android (Termux):**
```bash
curl -fsSL https://raw.githubusercontent.com/v7lthronyx1/filternet/main/install.sh | bash
filternet
```

**One-Command Adaptive Iran VPS Deploy (Ubuntu / Debian / RHEL / Alpine):**
```bash
curl -fsSL https://raw.githubusercontent.com/v7lthronyx1/filternet/main/scripts/vps-setup.sh | sudo bash -s -- --count 5 --qr
```

**Daily Commands:**
```bash
filternet                                                                # Interactive bilingual wizard (--lang fa for Persian)
filternet probe -i eth0 --redact                                         # Live 3-way check, DNS, DoQ/QUIC, DPI, Fastly full GET & cloud test
sudo filternet hosts-pin apply                                           # Pin Fastly POPs verified on full download (fixes 5.5 KB & ~41 KB stalls)
filternet wg-prepare raw.conf -o clean.conf                              # Optimize WireGuard .conf (MTU 1280, Keepalive 25, DoH Endpoint)
filternet dns-config --target apple -o bare-ip-doh.mobileconfig          # Generate iOS/macOS bare-IP DoH profile (or android / chrome / systemd)
filternet gen --ip 203.0.113.10 --protocols all --count 5 --qr -o ./out  # Generate 11-protocol bundles for 5 users + Fragment + QR
sudo filternet server add-user --users ali,sara                          # Add users to an existing FilterNet VPS deployment
```

---

<a id="persian"></a>

## راهنمای کامل فارسی

### قابلیت‌های جدید نسخه ۲.۰.۰ فیلترنت

۱. **منوی تعاملی ساده و دوزبانه (`filternet` / `filternet menu --lang fa`):**
   بدون حفظ کردن دستورها، روی **ویندوز، مک، لینوکس و اندروید (Termux)** کافی است `filternet` را اجرا کنید. قابلیت مخفی‌سازی IP (`--redact`) برای اشتراک‌گذاری امن خروجی هم اضافه شده است.
۲. **نصب تک‌دستوری روی تمام سیستم‌عامل‌ها (بدون پیش‌نیاز خارجی):**
   کل تولید کلید `X25519`، رندر QR کد در ترمینال و پکت تست `QUIC/DoQ` با پایتون خالص استاندارد نوشته شده است.
۳. **ممیزی و راه‌اندازی تک‌دستوری سرور VPS تطبیقی با فیلترینگ ایران (`scripts/vps-setup.sh`):**
   آی‌پی و دیتاسنتر سرور را بر اساس ریسک مسدودی در ایران بررسی می‌کند، بهترین SNI تمیز TLS `1.3` (`h2`) را پیدا می‌کند، `BBR` و فایروال را تنظیم و سرویس‌ها را با چند کلیک مستقر می‌کند.
۴. **تولید کانفیگ برای `۱۱` پروتکل به هر تعداد کاربر دلخواه (`filternet gen`):**
   - `vless-reality-vision` · `vless-reality-xhttp` · `vless-reality-grpc` · `vless-ws-cdn` · `vless-xhttp-cdn` · `vmess-ws` · `trojan-tls` · `ss2022` · `hysteria2` · `tuic` · `wireguard`
   - خروجی کامل لینک‌ها + اشتراک Base64 + **کانفیگ کلاینت Xray با TLS Fragment و DoH خالص `1.1.1.1` و دور زدن دامنه‌های `.ir`** + **Sing-box** + **Clash Meta** + **WireGuard** + **QR کد قابل اسکن مستقیم با دوربین گوشی**!
۵. **ارتقای تست‌های جرم‌شناسی مطابق موج فیلترینگ آذر ۱۴۰۵ (Dec 2026 Audit V4-LAN):**
   تفکیک سه‌مسیره مشکل آنتن/مودم از فیلترینگ هسته، تست مستقیم `DoQ 853` و `QUIC 443`، تست `rec_split_5`، و **تشخیص کامل قفل جدید ~۴۱ کیلوبایت روی سرورهای `151.101.130.132` و `151.101.66.132` Fastly**.

### نصب و اجرای فوری

**ویندوز (PowerShell):**
```powershell
irm https://raw.githubusercontent.com/v7lthronyx1/filternet/main/install.ps1 | iex
filternet menu --lang fa
```

**مک، لینوکس و اندروید (Termux):**
```bash
curl -fsSL https://raw.githubusercontent.com/v7lthronyx1/filternet/main/install.sh | bash
filternet menu --lang fa
```

**راه‌اندازی یک‌دستوری سرور VPS (برای مثال برای ۵ کاربر همراه با QR کد):**
```bash
curl -fsSL https://raw.githubusercontent.com/v7lthronyx1/filternet/main/scripts/vps-setup.sh | sudo bash -s -- --count 5 --qr
```

---

## Docs & Companion Forensics

- [Beginner Guide — No Tech Skills Needed (EN)](docs/BEGINNERS_GUIDE_EN.md) · [راهنمای ساده فارسی (FA)](docs/BEGINNERS_GUIDE_FA.md)
- [Cross-Platform Setup Guide (Windows, macOS, Linux, Android/Termux)](docs/CROSS_PLATFORM_GUIDE.md)
- [MCI (`AS197207`) Multi-Session Forensic Findings (V1–V4 Dec 2026)](docs/MCI_FORENSIC_FINDINGS.md)
- [Root Causes & Applied Fixes](docs/TIMELINE_AND_FIXES.md) · [Manual Diagnostics Guide](docs/DIAGNOSTICS_GUIDE.md)
- Full `dumpcap`/`tshark` PCAP captures & legal complaint bundles (`195.cra.ir`): **[shitnet](https://github.com/v7lthronyx1/shitnet)**

No private keys, subscriber IPs, or raw packet captures live in this repository ([SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md)).

MIT License — Copyright (c) 2026 **Aiden Azad (V7lthronyx)**
