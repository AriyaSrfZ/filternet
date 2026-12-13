import pathlib
import sys
from . import APP_NAME, BRAND, __version__
from .config_gen import PROTOCOL_ORDER, PROTOCOL_SPECS, build_user_bundle, create_deployment_state, export_bundle_to_dir
from .net_os import detect_active_interfaces, get_os, is_termux, redact_ip, supports_color
from .qr import render_qr_ascii
from .vps_audit import CLEAN_SNI_CANDIDATES, IRAN_FILTERING_PROFILES, inspect_vps

STRINGS = {
    "en": {
        "banner_sub": "Cross-Platform ISP Censorship Diagnostics, Adaptive Iran VPS & Config Suite",
        "menu_title": "Main Menu",
        "m1": "Quick Diagnostics (Test Filtering, DNS Spoofing, QUIC Drop, Root Cause)",
        "m2": "Generate Client & Server Configs (11 Protocols, Any User Count, Fragment, QR)",
        "m3": "Deploy or Manage Linux VPS (1-Command Audit, Adaptive Install, Add/Remove Users)",
        "m4": "Fix Debian/Ubuntu apt & PyPI Stalls (Fastly Mirror Pinning)",
        "m5": "Generate Encrypted DNS Configs (Android / iOS / macOS / Windows / Linux)",
        "m6": "WireGuard Iran Helper (Strip DNS, Pin IP, MTU 1280, Keepalive 25)",
        "ml": "Switch Language (English / Persian)",
        "mr": "Toggle IP Redaction Mode",
        "m0": "Exit",
        "prompt_choice": "Select an option",
        "press_enter": "Press Enter to return to menu...",
        "ask_ip": "VPS Public IP (e.g. 203.0.113.10)",
        "ask_domain": "CDN / TLS Domain (optional, press Enter to skip)",
        "ask_profile": "Iran Profile",
        "ask_protos": "Protocols comma-separated or 'all'",
        "ask_count": "Number of users (e.g. 1, 5, 25)",
        "ask_names": "Or custom comma-separated usernames (Enter for user1..userN)",
        "ask_sni": "Clean Reality SNI",
        "ask_out": "Export directory",
        "ask_qr": "Show terminal QR codes for share links? (y/n)",
        "done_gen": "Generated configs successfully at",
        "os_label": "Platform",
        "redact_on": "ON",
        "redact_off": "OFF",
        "bye": "Stay connected.",
    },
    "fa": {
        "banner_sub": "ابزار جامع تشخیص سانسور، ممیزی خودکار سرور و تولید کانفیگ ضدفیلتر ایران",
        "menu_title": "منوی اصلی",
        "m1": "تست سریع اینترنت (بررسی فیلترینگ، DNS جعلی، افت QUIC و علت‌یابی آنتن/هسته)",
        "m2": "ساخت کانفیگ اختصاصی (۱۱ پروتکل، تعداد دلخواه کاربر، فرگمنت + QR کد)",
        "m3": "نصب و مدیریت خودکار سرور VPS لینوکس (ممیزی + استقرار تطبیقی)",
        "m4": "رفع اختلال مخازن دبیان/اوبونتو و pip (تست کامل Fastly ضد ۴۱ کیلوبایت)",
        "m5": "ساخت فایل DNS رمزگذاری‌شده (اندروید / آیفون / ویندوز / مک / لینوکس)",
        "m6": "بهینه‌ساز WireGuard برای ایران (حذف DNS نشتی، پین IP، MTU 1280)",
        "ml": "تغییر زبان (فارسی / English)",
        "mr": "تغییر حالت مخفی‌سازی IP",
        "m0": "خروج",
        "prompt_choice": "گزینه مورد نظر را وارد کنید",
        "press_enter": "برای بازگشت به منو Enter بزنید...",
        "ask_ip": "آی‌پی عمومی سرور VPS",
        "ask_domain": "دامنه CDN یا TLS (اختیاری - برای رد شدن Enter بزنید)",
        "ask_profile": "پروفایل تطبیقی فیلترینگ ایران",
        "ask_protos": "پروتکل‌ها (با کاما جدا کنید یا all بنویسید)",
        "ask_count": "تعداد کاربران (مثلا 1 یا 5 یا 20)",
        "ask_names": "یا نام کاربران با کاما (خالی = user1..userN)",
        "ask_sni": "دامنه SNI تمیز برای Reality",
        "ask_out": "مسیر ذخیره فایل‌ها",
        "ask_qr": "نمایش QR کد در ترمینال برای اسکن گوشی؟ (y/n)",
        "done_gen": "کانفیگ‌ها با موفقیت ذخیره شدند در",
        "os_label": "سیستم‌عامل",
        "redact_on": "روشن",
        "redact_off": "خاموش",
        "bye": "موفق باشید.",
    },
}


class Palette:
    def __init__(self, enabled):
        self.enabled = enabled

    def _w(self, code, text):
        return f"\x1b[{code}m{text}\x1b[0m" if self.enabled else str(text)

    def cyan(self, s):
        return self._w("36;1", s)

    def green(self, s):
        return self._w("32;1", s)

    def yellow(self, s):
        return self._w("33;1", s)

    def red(self, s):
        return self._w("31;1", s)

    def dim(self, s):
        return self._w("2", s)

    def bold(self, s):
        return self._w("1", s)


def _prompt(label, default=None):
    suffix = f" [{default}]" if default is not None and default != "" else ""
    try:
        ans = input(f"  > {label}{suffix}: ").strip()
    except (EOFError, KeyboardInterrupt):
        return ""
    return ans if ans else (default or "")


def render_banner(pal, lang="en", redact=False):
    st = STRINGS.get(lang, STRINGS["en"])
    plat = f"{get_os()}" + (" (Termux)" if is_termux() else "")
    red_txt = st["redact_on"] if redact else st["redact_off"]
    line1 = f"{BRAND} {APP_NAME} v{__version__}  |  {st['os_label']}: {plat}  |  Redact: {red_txt}"
    line2 = st["banner_sub"]
    width = max(len(line1), len(line2), 70)
    top = "╭" + ("─" * (width + 2)) + "╮"
    bot = "╰" + ("─" * (width + 2)) + "╯"
    pad1 = " " * (width - len(line1))
    pad2 = " " * (width - len(line2))
    r1_head = f"{BRAND} {APP_NAME} v{__version__}"
    r1_tail = f"  |  {st['os_label']}: {plat}  |  Redact: {red_txt}"
    lines = [
        pal.cyan(top),
        pal.cyan("│ ") + pal.bold(r1_head) + pal.dim(r1_tail) + pad1 + pal.cyan(" │"),
        pal.cyan("│ ") + line2 + pad2 + pal.cyan(" │"),
        pal.cyan(bot),
    ]
    return "\n".join(lines)


def _wizard_generate(pal, lang, redact):
    st = STRINGS[lang]
    print()
    print(pal.bold("  Profiles:"))
    for k, v in IRAN_FILTERING_PROFILES.items():
        print(f"    - {pal.cyan(k)}: {v['title']}")
    print()
    print(pal.bold("  Protocols (11):"))
    print("    " + ", ".join(PROTOCOL_ORDER))
    print()
    srv_ip = _prompt(st["ask_ip"], "203.0.113.10")
    domain = _prompt(st["ask_domain"], "") or None
    prof = _prompt(st["ask_profile"], "iran-cdn-rescue" if domain else "iran-strict-2026")
    if prof not in IRAN_FILTERING_PROFILES:
        prof = "iran-strict-2026"
    default_protos = ",".join(IRAN_FILTERING_PROFILES[prof]["protocols"])
    protos = _prompt(st["ask_protos"], default_protos)
    count_raw = _prompt(st["ask_count"], "1")
    try:
        cnt = max(1, int(count_raw))
    except ValueError:
        cnt = 1
    names = _prompt(st["ask_names"], "") or None
    sni = _prompt(st["ask_sni"], CLEAN_SNI_CANDIDATES[0])
    out_dir = _prompt(st["ask_out"], str(pathlib.Path.cwd() / "filternet-configs"))
    state = create_deployment_state(
        server_ip=srv_ip,
        domain=domain,
        sni=sni,
        protocols=protos,
        profile=prof,
        users=names,
        count=cnt,
    )
    export_bundle_to_dir(state, out_dir)
    disp_ip = redact_ip(srv_ip) if redact else srv_ip
    print()
    print(pal.green(f"  {st['done_gen']}: {out_dir} (Server: {disp_ip})"))
    for u in state["users"][:5]:
        b = build_user_bundle(state, u)
        print(pal.bold(f"\n  [{u['name']}]"))
        for p, uri in b["uris"].items():
            shown = uri.replace(srv_ip, disp_ip) if redact else uri
            print(f"    {pal.cyan(p)}: {shown}")
    show_qr = _prompt(st["ask_qr"], "y").lower()
    if show_qr.startswith("y") and state["users"]:
        first_bundle = build_user_bundle(state, state["users"][0])
        first_proto = state["protocols"][0]
        first_uri = first_bundle["uris"][first_proto]
        print()
        print(pal.bold(f"  QR [{state['users'][0]['name']} / {first_proto}]"))
        print(render_qr_ascii(first_uri, invert=True, ansi=pal.enabled))


def _wizard_probe(pal, redact, actions):
    ifaces = detect_active_interfaces()
    if ifaces:
        print("\n  Interfaces:")
        for i in ifaces:
            print(f"    - {i}")
    iface = _prompt("Interface or IP to bind (Enter for default)", "") or None
    actions["probe"](iface=iface, redact=redact, lang_pal=pal)


def _wizard_vps(pal, redact, actions):
    domain = _prompt("Optional CDN domain for high-risk IPs / CDN Rescue", "") or None
    count_raw = _prompt("Initial number of user configs", "1")
    try:
        cnt = max(1, int(count_raw))
    except ValueError:
        cnt = 1
    prof = _prompt("Profile (auto / iran-strict-2026 / iran-mobile-mci / iran-cdn-rescue / iran-balanced)", "auto")
    dry = _prompt("Dry-run only (no systemd/binary changes)? (y/n)", "n").lower().startswith("y")
    actions["vps_deploy"](domain=domain, count=cnt, profile=None if prof == "auto" else prof, dry_run=dry, redact=redact)


def run_interactive_menu(actions, lang="en", no_color=False, redact=False):
    pal = Palette(supports_color(no_color=no_color))
    cur_lang = lang if lang in STRINGS else "en"
    cur_redact = redact
    while True:
        st = STRINGS[cur_lang]
        print()
        print(render_banner(pal, lang=cur_lang, redact=cur_redact))
        print(pal.bold(f"  {st['menu_title']}"))
        print(f"    [{pal.cyan('1')}] {st['m1']}")
        print(f"    [{pal.cyan('2')}] {st['m2']}")
        print(f"    [{pal.cyan('3')}] {st['m3']}")
        print(f"    [{pal.cyan('4')}] {st['m4']}")
        print(f"    [{pal.cyan('5')}] {st['m5']}")
        print(f"    [{pal.cyan('6')}] {st['m6']}")
        print(f"    [{pal.yellow('L')}] {st['ml']}    [{pal.yellow('R')}] {st['mr']}")
        print(f"    [{pal.dim('0')}] {st['m0']}")
        choice = _prompt(st["prompt_choice"], "").lower()
        if not choice or choice == "0" or choice in ("q", "exit"):
            print(f"\n  {st['bye']}")
            return 0
        try:
            if choice == "1":
                _wizard_probe(pal, cur_redact, actions)
            elif choice == "2":
                _wizard_generate(pal, cur_lang, cur_redact)
            elif choice == "3":
                _wizard_vps(pal, cur_redact, actions)
            elif choice == "4":
                dry = _prompt("Apply pins to hosts/apt or dry-run only? (apply/dry)", "dry") != "apply"
                actions["hosts_pin"](dry_run=dry)
            elif choice == "5":
                target = _prompt("Target (android / apple / chrome / systemd / crossplatform)", "crossplatform")
                actions["dns_config"](target=target)
            elif choice == "6":
                inp = _prompt("Path to WireGuard .conf file", "")
                if inp:
                    outp = _prompt("Output path", inp + ".iran.conf")
                    actions["wg_prepare"](inp=inp, outp=outp)
            elif choice == "l":
                cur_lang = "fa" if cur_lang == "en" else "en"
                continue
            elif choice == "r":
                cur_redact = not cur_redact
                continue
            else:
                print(pal.yellow("  Unknown option."))
        except SystemExit as e:
            if str(e):
                print(pal.red(f"  Error: {e}"))
        except Exception as e:
            print(pal.red(f"  Error: {e}"))
        try:
            input(f"\n  {st['press_enter']}")
        except (EOFError, KeyboardInterrupt):
            return 0
