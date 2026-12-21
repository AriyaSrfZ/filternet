import concurrent.futures
from .net_os import http_fetch_pinned

DEBIAN_POPS = (
    "146.75.118.132",
    "151.101.18.132",
    "151.101.130.132",
    "151.101.66.132",
    "151.101.2.132",
    "151.101.194.132",
)
SECURITY_POPS = ("151.101.194.132", "151.101.130.132", "146.75.118.132")
PYPI_POPS = ("151.101.0.223", "151.101.64.223", "151.101.130.132")


def probe_fastly_debian_range(ip, rng="0-20479", source_ip=None, timeout=6.0, bind_iface=None):
    r = http_fetch_pinned(
        ip,
        "deb.debian.org",
        "/debian/dists/stable/Release",
        port=80,
        https=False,
        headers={"Range": f"bytes={rng}"},
        timeout=timeout,
        source_ip=source_ip,
        bind_iface=bind_iface,
    )
    return {
        "rc": 0 if r["ok"] else 28,
        "http_code": r["http_code"],
        "bytes": r["bytes"],
        "mbps": r["mbps"],
        "err": r["err"],
    }


def probe_fastly_debian_full(ip, path="/debian/dists/stable/main/binary-amd64/Packages.xz", source_ip=None, timeout=8.0, bind_iface=None):
    r = http_fetch_pinned(
        ip,
        "deb.debian.org",
        path,
        port=80,
        https=False,
        headers={"Range": "bytes=0-524287"},
        timeout=timeout,
        source_ip=source_ip,
        bind_iface=bind_iface,
    )
    b = r["bytes"]
    complete = bool(r["ok"] and r["http_code"] in (200, 206) and b >= 480000)
    if complete:
        stage = "ok"
    elif b == 0:
        stage = "zero_bytes"
    elif b < 12000:
        stage = "early_5kb"
    elif b < 120000:
        stage = "mid_41kb"
    elif b < 262144:
        stage = "mid_128kb"
    elif b < 480000:
        stage = "mid_256kb"
    else:
        stage = "partial"
    return {
        "rc": 0 if complete else 28,
        "http_code": r["http_code"],
        "bytes": b,
        "mbps": r["mbps"],
        "stalled": not complete,
        "stall_stage": stage,
        "err": r["err"] if r["err"] else (None if complete else f"stalled at {b} B ({stage})"),
    }


def run_fastly_checks(source_ip=None, bind_iface=None):
    range_tasks = [
        ("151.101.18.132_4k", "151.101.18.132", "0-4095"),
        ("151.101.18.132_20k", "151.101.18.132", "0-20479"),
        ("146.75.118.132_20k", "146.75.118.132", "0-20479"),
        ("151.101.130.132_20k", "151.101.130.132", "0-20479"),
    ]
    full_tasks = [
        ("151.101.18.132_full", "151.101.18.132"),
        ("151.101.130.132_full", "151.101.130.132"),
        ("151.101.66.132_full", "151.101.66.132"),
        ("146.75.118.132_full", "146.75.118.132"),
        ("151.101.2.132_full", "151.101.2.132"),
        ("151.101.194.132_full", "151.101.194.132"),
    ]
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        futs = {k: ex.submit(probe_fastly_debian_range, ip, rng, source_ip, 6.0, bind_iface) for k, ip, rng in range_tasks}
        for k, ip in full_tasks:
            futs[k] = ex.submit(probe_fastly_debian_full, ip, "/debian/dists/stable/main/binary-amd64/Packages.xz", source_ip, 8.0, bind_iface)
        return {k: fut.result() for k, fut in futs.items()}


def pick_healthy_mirrors(source_ip=None, bind_iface=None):
    deb_ip = None
    for ip in DEBIAN_POPS:
        res = probe_fastly_debian_full(ip, source_ip=source_ip, timeout=8.0, bind_iface=bind_iface)
        if res["rc"] == 0 and not res["stalled"]:
            deb_ip = ip
            break
    if not deb_ip:
        return None

    sec_ip = SECURITY_POPS[0]
    for ip in SECURITY_POPS:
        r = http_fetch_pinned(ip, "security.debian.org", "/debian-security/dists/stable-security/Release", port=443, https=True, timeout=6.0, source_ip=source_ip, bind_iface=bind_iface)
        if r["http_code"] in (200, 301, 302):
            sec_ip = ip
            break

    pypi_ip = PYPI_POPS[0]
    for ip in PYPI_POPS:
        r = http_fetch_pinned(ip, "pypi.org", "/", port=443, https=True, timeout=6.0, source_ip=source_ip, bind_iface=bind_iface)
        if r["http_code"] in (200, 301, 302):
            pypi_ip = ip
            break

    return {
        "deb.debian.org": deb_ip,
        "security.debian.org": sec_ip,
        "pypi.org": pypi_ip,
    }
