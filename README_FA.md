# FilterNet v2.1 (فیلترنت)

**موتور خالص Go با گزارش HTML تعاملی (آماده اتصال تک‌تابعی به هسته هیدیفای)، تست سرعت داخلی در برابر بین‌المللی، ممیزی خودکار سرور VPS و تولید کانفیگ (`۱۱` پروتکل، فرگمنت و QR کد) — ساخته‌شده توسط Aiden Azad ([V7lthronyx](https://github.com/v7lthronyx1))**

> **[English README (README.md)](README.md)** · **[راهنمای اتصال به Hiddify / Go Core](docs/HIDDIFY_INTEGRATION.md)** · **[راهنمای ساده قدم‌به‌قدم فارسی](docs/BEGINNERS_GUIDE_FA.md)** · **[راهنمای ویندوز/مک/لینوکس/اندروید](docs/CROSS_PLATFORM_GUIDE.md)** · **[گزارش فنی آذر ۱۴۰۵ (AS197207)](docs/MCI_FORENSIC_FINDINGS.md)**

---

## چه چیزهایی در نسخه ۲.۱ اضافه شده است؟

- **موتور مستقل Pure Go بدون هیچ پکیج خارجی (`pkg/filternet`) + ابزار مستقل `cmd/filternet-go`:**
  آماده اجرا با یک فراخوانی تابع `filternet.RunToHTML(ctx, opts)` در هسته **`hiddify-core` / `sing-box` / اندروید / iOS / دسکتاپ** همراه با هوک‌های `SocketProtector` و `CustomDialContext` (بدون تغییر یا وابستگی به ابزار مستقل پایتون). ببینید: **[راهنمای اتصال هیدیفای (HIDDIFY_INTEGRATION.md)](docs/HIDDIFY_INTEGRATION.md)**.
- **گزارش کاملاً آفلاین و دوزبانه HTML (`RunToHTML`):**
  دارای کلید تغییر زنده `فارسی / English`، خروجی آماده چاپ و PDF برای شکایت `195.cra.ir`، نمودار برداری `SVG` سرعت، تفکیک خطای آنتن/داخلی/فیلترینگ و امضای `SHA-256`.
- **تست سرعت داخل کشور (`IR`) در برابر خارج از کشور (`EXT`):**
  مقایسه دقیق دانلود و آپلود چندجریانه، پینگ `p50`/`p95`، جیتر و Packet Loss بین سرورهای داخلی و بین‌المللی.
- **منوی تعاملی دوزبانه (`filternet menu --lang fa`)** بدون نیاز به حفظ کردن دستورات ترمینال، با پشتیبانی مخفی‌سازی خودکار IP (`--redact`).
- **نصب یک‌دستوری** برای **Windows**، **macOS**، **Linux** و **Android (Termux)** بدون نیاز به هیچ پکیج اضافی (`Python 3.9+` خالص).
- **اسکریپت نصب یک‌خطی روی VPS لینوکس (`scripts/vps-setup.sh`)** که دیتاسنتر را از نظر بلک‌هول در ایران می‌سنجد، SNI تمیز `TLS 1.3 + h2` انتخاب می‌کند، `BBR` و فایروال را ست می‌کند و هر تعداد کاربر بخواهید تحویل می‌دهد.
- **پشتیبانی کامل از `۱۱` پروتکل + فرگمنت Xray:**
  `vless-reality-vision` · `vless-reality-xhttp` · `vless-reality-grpc` · `vless-ws-cdn` · `vless-xhttp-cdn` · `vmess-ws` · `trojan-tls` · `ss2022` · `hysteria2` · `tuic` · `wireguard`
- **به‌روزرسانی کامل تست‌های فیلترینگ مطابق موج آذر ۱۴۰۵ (Dec 2026):**
  تفکیک آنتن/مودم از فیلترینگ هسته، تست `DoQ 853` و `HTTP/3 QUIC 443`، تست `rec_split_5` و کشف قفل جدید **`~41 KB`** در سرورهای `151.101.130.132` و `151.101.66.132` Fastly.

![منوی تعاملی فیلترنت ۲ در محیط واقعی کالی لینوکس](docs/images/01_filternet_overview.png)

## مقایسه زنده مسیر مستقیم ایران در برابر مسیر بدون فیلتر + تست E2E

![مقایسه واقعی گزارش HTML روی همراه اول بدون وی‌پی‌ان در برابر سرور تمیز](docs/images/06_filtering_vs_clean_comparison.png)

![خروجی واقعی تست E2E از پشت وی‌پی‌ان روی همراه اول و عبور موفق Reality + Fragment](docs/images/07_live_e2e_terminal_verification.png)

---

## یافته‌های واقعی آذر ۱۴۰۵ (تست از پشت LAN همراه اول `eth0`)

![خروجی واقعی بررسی فیلترینگ در محیط کالی لینوکس](docs/images/02_how_filtering_breaks_things.png)

| نشانه مشکل | یافته دقیق در بررسی آذر ۱۴۰۵ (Audit V4-LAN) | راه‌حل آماده در FilterNet v2.0 |
| :--- | :--- | :--- |
| کندی و قطعی به خاطر آنتن است یا فیلترینگ؟ | مودم/لان `0.0%` افت (`0.59 ms`)، شبکه داخلی `15/15` سالم (`32.61 Mbps`) و مسیر تمیز خارجی (`18.19 Mbps`) هم‌زمان با افت `16.7%–23.3%` روی VPN | بخش `[0]` علت‌یابی سه‌لایه (`filternet probe`) |
| سایت‌ها و VPN به سرور نمی‌رسند | DNS جعلی در کپچر از `102` به **`176` (`+72.5%`)** جهش کرد و رکورد `HTTPS` از `22` به `8` سقوط کرد؛ `DoT 0/7`، `DoH دامنه 0/5`، `DoQ 0/2` و `HTTP/3 0/6` | `filternet dns-config --target apple\|android\|chrome\|crossplatform\|systemd` |
| دانلود `apt` و `pip` وسط کار قفل می‌شود | نود `151.101.18.132` روی **`5.5 KB`** (با **`75`** ارسال مجدد) و دو نود **`151.101.130.132`** و **`151.101.66.132`** روی **`~41 KB`** قفل می‌کنند؛ فقط **`146.75.118.132`** سالم است (`1.71 Mbps`) | `sudo filternet hosts-pin apply` (تست کامل فایل کامل قبل از پین کردن) |
| قطع ارتباط ناگهانی وسط لود سایت | **`143`** بسته جعلی `TCP RST` با `TTL=60` (`86.7%`) در `51.03 ms`؛ `ECH GREASE = 0/18` ولی `rec_split_2/5 = 11/18` | کانفیگ خودکار `Xray Fragment` + `Reality Vision` + `XHTTP` |
| بعضی سرورهای ابری اصلاً پینگ یا سرعت نمی‌دهند | قطع **`35.6%` (`21/59`)**: `Linode 5/6`، `DigitalOcean 6/7`، `OVH 4/5` با حلقه روتر `10.71.111.x` تا `7,628 ms` و افت `75%` | `filternet server audit` و سوئیچ خودکار به پروفایل `iran-cdn-rescue` |

---

## ممیزی و راه‌اندازی سرور + تولید کانفیگ چندکاربره با QR

![پیشنمایش ممیزی و نصب تطبیقی سرور VPS در کالی لینوکس](docs/images/03_tools_and_fixes_preview.png)

![خروجی ساخت کانفیگ چندپروتکلی با QR کد قابل اسکن گوشی](docs/images/04_cross_platform_quickstart.png)

### نصب یک‌دستوری (Windows / macOS / Linux / Android-Termux)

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

**راه‌اندازی تک‌دستوری روی سرور VPS جدید لینوکس (برای مثال برای ۵ کاربر):**
```bash
curl -fsSL https://raw.githubusercontent.com/v7lthronyx1/filternet/main/scripts/vps-setup.sh | sudo bash -s -- --count 5 --qr
```

### دستورات پرکاربرد روزانه

```bash
filternet                                                                # باز کردن منوی تعاملی فارسی/انگلیسی
filternet probe -i eth0 --redact                                         # تست کامل سه‌لایه، DNS، DoQ/QUIC، DPI، Fastly و کلودها بدون لو رفتن IP
sudo filternet hosts-pin apply                                           # پین کردن نود سالم Fastly و رفع قفل 5.5 KB و 41 KB در apt و pip
filternet wg-prepare raw.conf -o clean.conf                              # استانداردسازی فایل WireGuard (تنظیم MTU 1280 و Keepalive 25)
filternet dns-config --target android                                    # راهنمای DoH خالص 1.1.1.1 برای اندروید (و apple / chrome / systemd)
filternet gen --ip 203.0.113.10 --protocols all --count 3 --qr -o ./out  # تولید تمام ۱۱ پروتکل با Xray Fragment و QR برای ۳ کاربر
sudo filternet server add-user --users sara,reza                         # اضافه کردن کاربر جدید به سرور مستقرشده
sudo filternet server list                                               # مشاهده لیست کاربران، پورت‌ها و وضعیت سرویس‌ها
```

---

## مستندات تکمیلی و لایسنس

- [راهنمای اتصال به Hiddify / Go Core (`pkg/filternet`)](docs/HIDDIFY_INTEGRATION.md)
- [راهنمای ساده قدم‌به‌قدم فارسی](docs/BEGINNERS_GUIDE_FA.md) · [Plain-Language Guide (EN)](docs/BEGINNERS_GUIDE_EN.md)
- [راهنمای جامع سیستم‌عامل‌ها (Windows, macOS, Linux, Android/Termux)](docs/CROSS_PLATFORM_GUIDE.md)
- [گزارش فنی و آماری چهارمرحله‌ای همراه اول (`AS197207`) تا آذر ۱۴۰۵](docs/MCI_FORENSIC_FINDINGS.md)
- اگر برای ثبت شکایت رسمی در سامانه **۱۹۵** یا تحلیل `PCAPNG` و PDF مستندسازی نیاز دارید، از پروژه مکمل **[shitnet](https://github.com/v7lthronyx1/shitnet)** استفاده کنید.

هیچ کلید خصوصی، IP مشترک یا فایل کپچر خامی در این مخزن قرار ندارد ([SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md)).

MIT License — Copyright (c) 2026 **Aiden Azad (V7lthronyx)**
