# MCI (`AS197207`) Audit V6 Forensic Findings & `v2.4.0` Upgrades (Dec 18, 2026)

Controlled packet-level audit (`AUDIT-V6-AS197207-MCI-ETH-01`) over direct MCI Ethernet tethering (`eth0`, redacted `5.213.x.x/24`) behind an untouched control VPN (`100/100 CLEAN_UNFILTERED_CONNECTION`).

---

## Verified Escalation vs Audit V4 (`2026-12-12 -> 2026-12-18`)

1. **Clean Hardware & Sequential PortQuiz Baseline:**
   - `eth0` `1000 Mbps Full-Duplex` (`rx_errors=0`, `tx_errors=0`), gateway `0.0%` loss (`p50 0.599 ms`, jitter `0.069 ms`), MCI core hop `0.0%` loss (`p50 34.6 ms`), `7/7` ICMP bursts `0.0%` loss, `5/5` TCP/443 stability `20/20`, `11/11` MTR ICMP `0.0%` loss, `PMTU 1500 B` clean, sequential `PortQuiz` `12/12 OPEN`.
   - `FilterNet Go v2.3.0` (`Region: ir`): `8/100 EXTREME` (`ISP_CORE_FILTERING_CONFIRMED`).

2. **DNS Poisoning Escalation Across UDP & TCP (`53` & `5353`):**
   - `30/122` domains hijacked (`28` sinkhole `10.10.34.36` including `pages.dev`, `netlify.app`, `herokuapp.com`, `firebaseapp.com`, `digitaloceanspaces.com` + `2` forced SafeSearch `google.com`, `www.google.com` -> `216.239.38.120`).
   - `20/20` reachable external resolvers hijacked across **both UDP and TCP** (`53` and `5353`, unlike TCI `AS58224` where `TCP/53` remained clean).
   - Wire PCAP (`840` replies): **`190` poisoned (`+7.95%` vs `176` in V4)**, `28` dual-reply races, median RTT `49.93 ms` vs `157.34 ms` (Mann-Whitney $p = 2.87 \times 10^{-62}$), median IP TTL `191.0` vs `51.0` ($p = 4.99 \times 10^{-45}$).

3. **DPI Dual-TTL Surge (`TTL=60` + `TTL=191/192`):**
   - `119` TCP/443 RSTs (`109/119 = 91.6%` TTL mismatch vs server `SYN-ACK`): **`90` @ `TTL=60` (`75.6%`) + `16` @ `TTL=191/192` (`13.4%`: `8` @ `191`, `8` @ `192`)**, up from `1` in V3 and `0` in V4 RSTs.
   - Median RST delta `44.59 ms` vs `ServerHello` `161.41 ms` ($p = 1.24 \times 10^{-19}$); zero inline `HTTP 302`-in-TLS (clear contrast vs TCI `AS58224`).
   - Dual-server synthetic 404 trap: `12/20` RST on Hetzner and Vultr + `12/20` `NSV` HTTP/80 blockpage; `rec_split_2` / `rec_split_5` bypassed **`11/11` reachable RST targets (`0` RSTs)**.

4. **Cloudflare `1.1.1.1` Bare-IP DoH Failure & Multi-Provider Alternatives:**
   - `DoT TCP/853`: `0/9`; Domain DoH: `0/4`; `QUIC/DoQ`: `0/8` `aioquic`, `0/5` `HTTP/3`, `0/86` UDP replies (`udp/443: 68->0`, `udp/853: 18->0`).
   - `1.1.1.1` / `1.0.0.1` bare-IP DoH timed out in live Go `v2.4.0` testing over **both HTTP/1.1 and HTTP/2** (and failed `curl --http1.1` with `TLS alert 40`), whereas **`9.9.9.9` (HTTP/2 RFC 8484), `8.8.8.8`, and `94.140.14.14` all returned `200 OK`**.

5. **Fastly `6/6` Collapse (`512 KB`) & Single-Stream International Throttling:**
   - Authoritative `deb.debian.org` `512 KB` sweep: **`0/6` POPs completed on MCI vs `6/6` on VPN** (`146.75.118.132` stalled at `245,618 B` in `05b`, `258,692 B` in Go EN, and **`407,100 B` (`mid_256kb`)** in the live `v2.4.0` verification where `151.101.2.132` briefly completed `524,288 B`).
   - International single-stream download (`27.13–34.93 Mbps`) measured **47%–64%** of 4-stream capacity (`54.16–57.61 Mbps`).

---

## FilterNet `v2.4.0` Countermeasures Implemented

- Added `FetchHTTPPinnedH2` and RFC 8484 wire DoH probes (`doh_ip_1111_h2`, `doh_ip_8888`, `doh_ip_9999` H2, `doh_ip_adguard`) plus dynamic `RecommendedDNS` selection and `Cloudflare1111H1Broken` / fallback warnings.
- Expanded Fastly Debian mirror sweeps to **all 6 POPs** with **`512 KB` Range (`bytes=0-524287`)**, added `mid_256kb` stall stage, and fixed the empty `healthy POP: .` verdict bug via `FastlyAllStalled`.
- Switched `PortQuiz` TCP probes to sequential execution in both Go and Python to prevent parallel burst false timeouts.
- Added `IntlSingleStreamRatio` single-stream throttling detection (`< 70%` of multi-stream capacity).
- Updated `iran-mobile-mci` profile, Android/Chrome DNS guides, and `docs/HIDDIFY_INTEGRATION.md`.
