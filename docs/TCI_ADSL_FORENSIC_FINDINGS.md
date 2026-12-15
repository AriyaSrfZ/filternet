# TCI / Mokhaberat ADSL (`AS58224`) Forensic Findings (Dec 2026)

Controlled packet-level audit (`AUDIT-V5-AS58224-ADSL-MJ-01`) comparing direct TCI/Sepanta Basenet ADSL (`AS58224`) against a simultaneous unfiltered control tunnel on the exact same copper subscriber line.

---

## Verified Telemetry Summary (`AS58224`)

1. **Copper & Hardware Isolation:**
   - Wi-Fi to modem (`wlan0`): `0.0%` ICMP loss (`4.07 ms` avg, `2.35 ms` jitter, `0` wireless retries).
   - TCI BRAS hop 2: `0.0%` loss (`39.06 ms` avg); PPPoE PMTU `1492 B` (`1464 + 28`) clean.
   - Domestic targets (`IranServer` / `ArvanCloud`): `8.26 / 8.17 Mbps`, `0.05% / 0.07%` TCP retransmissions.
   - Health verdict: `8/100` (`EXTREME` — `ISP_CORE_FILTERING_CONFIRMED`).

2. **Inline `HTTP/1.1 302 found` Injection Inside TLS (TCP/443 & DoT/853):**
   - Across `101` DPI port-443 streams, `17` cloud port-443 streams, and `8` DoT port-853 streams (`126` frames total), TCI middleboxes injected plaintext `HTTP/1.1 302 found` (`Location: http://10.10.34.35:80` / `.34:80`) directly into the TLS socket (`100.0%` fixed IP `TTL=54`, median `43.85 ms` vs `208.26 ms` real `ServerHello`; Mann-Whitney $U = 171$, $p = 4.66 \times 10^{-41}$).

3. **UDP/53 DNS Poisoning vs Clean TCP/53 Fallback:**
   - `30 / 122` domains hijacked (`28` sinkhole `10.10.34.x` + `2` forced Google SafeSearch `216.239.38.120` with `TTL=1`), including developer/cloud domains (`pages.dev`, `netlify.app`, `herokuapp.com`, `firebaseapp.com`, `digitaloceanspaces.com`).
   - All tested public resolvers on `UDP/53` were forged (`39.14 ms` median, `TTL=54` vs `157.81 ms`, `TTL=55`; $p = 2.01 \times 10^{-55}$), while **`TCP/53` on `1.1.1.1` / `94.140.14.14`** returned clean unspoofed replies alongside bare-IP DoH (`https://1.1.1.1/dns-query`).

4. **Alternate Port Blocking & 100% UDP/QUIC Drop:**
   - `PortQuiz`: `20 / 35` TCP ports reachable (`34 / 35` on control tunnel); **14 critical ports** timed out (`53, 143, 2083, 3306, 3389, 4500, 5060, 5222, 5432, 8080, 8443, 8888, 9001, 51820`).
   - `QUIC` (`UDP/443`, `68` pkts) and `DoQ` (`UDP/853`, `18` pkts): `0 / 86` replies (`100%` dropped); `DoT` (`TCP/853`): `0 / 9`.

5. **Cloud Degradation & Fastly `128–256 KB` Mid-Stream Stalls:**
   - `Vultr-FRA` suffered `87.5%` ICMP loss and collapsed to `0.02 Mbps` (`15.66 Mbps` via control); `GitHub` dropped to `2.32 Mbps` (`3.36%` TCP retx vs `29.14 Mbps` control).
   - Fastly `deb.debian.org`: `151.101.66.132` and `.130.132` stalled at `0 B`; `146.75.118.132`, `.2.132`, `.194.132` stalled after `128 KB` (`128–256 KB` window); **`151.101.18.132`** completed `512 KB` cleanly.

6. **FilterNet `v2.3.0` Countermeasures Implemented:**
   - Go + Python DPI classifiers detect `RAW_HTTP_HTTP/1.1 302` injection directly inside TLS streams (`InlineHTTP302Injected`).
   - Added `tcp53_1111_x` (`TCP/53`) probe alongside bare-IP DoH (`TCP53CleanFallback`).
   - Added `PortQuiz` `2083` & `8443` alt-HTTPS port checks (`AltPortsBlocked`).
   - Upgraded Fastly `ProbeFastlyDebianFull` to `320 KB` Range on `Packages.xz` to detect `128–256 KB` stalls (`mid_128kb`) and added `.18.132` to `DEBIAN_POPS` fallback order.
   - Added `iran-adsl-tci` VPS profile (`TCP/443` only, `split_2b` / `tlshello,2-10,1-3`, `no UDP`) and prioritized `split_2b` when it outperforms record-level splits (`13/13` = `100%` bypass on `AS58224`).
