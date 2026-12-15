import io
import json
import os
import pathlib
import platform
import shutil
import subprocess
import urllib.request
import zipfile
from .config_gen import (
    PROTOCOL_SPECS,
    add_users_to_state,
    build_user_bundle,
    create_deployment_state,
    export_bundle_to_dir,
    remove_user_from_state,
)
from .vps_audit import inspect_vps

DEFAULT_SYSTEM_STATE_DIR = "/etc/filternet"


def resolve_state_dir(state_dir=None):
    if state_dir:
        return pathlib.Path(state_dir).expanduser().resolve()
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    if is_root and os.name != "nt":
        return pathlib.Path(DEFAULT_SYSTEM_STATE_DIR)
    return pathlib.Path.home() / ".config" / "filternet" / "server"


def _run(cmd, check=False):
    return subprocess.run(cmd, capture_output=True, text=True, check=check)


def _sys_arch_tags():
    m = platform.machine().lower()
    if m in ("x86_64", "amd64"):
        return "64", "amd64"
    if m in ("aarch64", "arm64"):
        return "arm64-v8a", "arm64"
    return "64", "amd64"


def ensure_tls_cert(cert_path, key_path, cn="www.microsoft.com", dry_run=False):
    cp = pathlib.Path(cert_path)
    kp = pathlib.Path(key_path)
    if cp.exists() and kp.exists():
        return {"ok": True, "created": False, "cert": str(cp), "key": str(kp)}
    if dry_run:
        return {"ok": True, "created": False, "dry_run": True, "cert": str(cp), "key": str(kp)}
    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        return {"ok": False, "err": "openssl binary not found"}
    cp.parent.mkdir(parents=True, exist_ok=True)
    kp.parent.mkdir(parents=True, exist_ok=True)
    p = _run([
        openssl_bin,
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-days",
        "3650",
        "-nodes",
        "-keyout",
        str(kp),
        "-out",
        str(cp),
        "-subj",
        f"/CN={cn}",
    ])
    return {"ok": p.returncode == 0, "created": p.returncode == 0, "cert": str(cp), "key": str(kp), "err": p.stderr.strip() if p.returncode else None}


def enable_bbr(dry_run=False):
    if dry_run:
        return {"ok": True, "dry_run": True}
    if platform.system().lower() != "linux":
        return {"ok": False, "err": "BBR sysctl is Linux-only"}
    sysctl_file = pathlib.Path("/etc/sysctl.d/99-filternet-bbr.conf")
    sysctl_file.parent.mkdir(parents=True, exist_ok=True)
    sysctl_file.write_text("net.core.default_qdisc = fq\nnet.ipv4.tcp_congestion_control = bbr\n", encoding="utf-8")
    p = _run(["sysctl", "-p", str(sysctl_file)])
    return {"ok": p.returncode == 0, "err": p.stderr.strip() if p.returncode else None}


def install_engine_binary(engine, dry_run=False):
    xray_tag, go_arch = _sys_arch_tags()
    if dry_run:
        return {"engine": engine, "ok": True, "dry_run": True}
    if engine == "xray":
        dest = pathlib.Path("/usr/local/bin/xray")
        if dest.exists():
            return {"engine": "xray", "ok": True, "already_installed": True, "path": str(dest)}
        url = f"https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-{xray_tag}.zip"
        req = urllib.request.Request(url, headers={"User-Agent": "FilterNet/2.0"})
        with urllib.request.urlopen(req, timeout=45) as resp:
            raw = resp.read()
        dest.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            with zf.open("xray") as src, dest.open("wb") as dst:
                dst.write(src.read())
            for asset in ("geoip.dat", "geosite.dat"):
                if asset in zf.namelist():
                    with zf.open(asset) as src, (dest.parent / asset).open("wb") as dst:
                        dst.write(src.read())
        os.chmod(dest, 0o755)
        return {"engine": "xray", "ok": True, "path": str(dest)}
    if engine == "hysteria2":
        dest = pathlib.Path("/usr/local/bin/hysteria")
        if dest.exists():
            return {"engine": "hysteria2", "ok": True, "already_installed": True, "path": str(dest)}
        url = f"https://github.com/apernet/hysteria/releases/latest/download/hysteria-linux-{go_arch}"
        req = urllib.request.Request(url, headers={"User-Agent": "FilterNet/2.0"})
        with urllib.request.urlopen(req, timeout=45) as resp:
            raw = resp.read()
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(raw)
        os.chmod(dest, 0o755)
        return {"engine": "hysteria2", "ok": True, "path": str(dest)}
    if engine == "tuic":
        dest = pathlib.Path("/usr/local/bin/tuic-server")
        if dest.exists():
            return {"engine": "tuic", "ok": True, "already_installed": True, "path": str(dest)}
        rust_arch = "x86_64" if go_arch == "amd64" else "aarch64"
        url = f"https://github.com/EAimTY/tuic/releases/download/tuic-server-1.0.0/tuic-server-1.0.0-{rust_arch}-unknown-linux-gnu"
        req = urllib.request.Request(url, headers={"User-Agent": "FilterNet/2.0"})
        with urllib.request.urlopen(req, timeout=45) as resp:
            raw = resp.read()
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(raw)
        os.chmod(dest, 0o755)
        return {"engine": "tuic", "ok": True, "path": str(dest)}
    if engine == "wireguard":
        if shutil.which("wg-quick"):
            return {"engine": "wireguard", "ok": True, "already_installed": True}
        if shutil.which("apt-get"):
            _run(["apt-get", "update", "-qq"])
            p = _run(["apt-get", "install", "-y", "-qq", "wireguard-tools"])
            return {"engine": "wireguard", "ok": p.returncode == 0, "err": p.stderr.strip() if p.returncode else None}
        if shutil.which("dnf"):
            p = _run(["dnf", "install", "-y", "wireguard-tools"])
            return {"engine": "wireguard", "ok": p.returncode == 0, "err": p.stderr.strip() if p.returncode else None}
        return {"engine": "wireguard", "ok": False, "err": "Install wireguard-tools manually"}
    return {"engine": engine, "ok": False, "err": f"Unknown engine: {engine}"}


def render_systemd_units(state, state_dir):
    base = pathlib.Path(state_dir)
    engines = {PROTOCOL_SPECS[p]["engine"] for p in state["protocols"] if p in PROTOCOL_SPECS}
    units = {}
    if "xray" in engines:
        units["filternet-xray.service"] = "\n".join([
            "[Unit]",
            "Description=FilterNet Xray Multi-Protocol Service",
            "After=network.target nss-lookup.target",
            "",
            "[Service]",
            "Type=simple",
            f"ExecStart=/usr/local/bin/xray run -c {base / 'server' / 'xray' / 'config.json'}",
            "Restart=on-failure",
            "RestartSec=3s",
            "LimitNOFILE=1048576",
            "",
            "[Install]",
            "WantedBy=multi-user.target",
        ]) + "\n"
    if "hysteria2" in engines:
        units["filternet-hysteria.service"] = "\n".join([
            "[Unit]",
            "Description=FilterNet Hysteria2 QUIC Service",
            "After=network.target",
            "",
            "[Service]",
            "Type=simple",
            f"ExecStart=/usr/local/bin/hysteria server -c {base / 'server' / 'hysteria' / 'config.yaml'}",
            "Restart=on-failure",
            "RestartSec=3s",
            "LimitNOFILE=1048576",
            "",
            "[Install]",
            "WantedBy=multi-user.target",
        ]) + "\n"
    if "tuic" in engines:
        units["filternet-tuic.service"] = "\n".join([
            "[Unit]",
            "Description=FilterNet TUIC v5 Service",
            "After=network.target",
            "",
            "[Service]",
            "Type=simple",
            f"ExecStart=/usr/local/bin/tuic-server -c {base / 'server' / 'tuic' / 'config.json'}",
            "Restart=on-failure",
            "RestartSec=3s",
            "",
            "[Install]",
            "WantedBy=multi-user.target",
        ]) + "\n"
    return units


def open_firewall_ports(state, dry_run=False):
    rules = []
    for p in state["protocols"]:
        port = state["ports"][p]
        proto = PROTOCOL_SPECS[p]["transport"]
        rules.append((port, proto))
    if dry_run:
        return {"ok": True, "dry_run": True, "rules": rules}
    ufw = shutil.which("ufw")
    fwd = shutil.which("firewall-cmd")
    applied = []
    if ufw:
        st = _run([ufw, "status"])
        if "Status: active" in (st.stdout or ""):
            for port, proto in rules:
                _run([ufw, "allow", f"{port}/{proto}"])
                applied.append(f"ufw:{port}/{proto}")
    elif fwd:
        for port, proto in rules:
            _run([fwd, "--permanent", f"--add-port={port}/{proto}"])
            applied.append(f"firewalld:{port}/{proto}")
        _run([fwd, "--reload"])
    return {"ok": True, "rules": rules, "applied": applied}


def load_state(state_dir=None):
    base = resolve_state_dir(state_dir)
    fp = base / "state.json"
    if not fp.exists():
        raise FileNotFoundError(f"No FilterNet server deployment found at {fp}")
    return json.loads(fp.read_text(encoding="utf-8"))


def save_and_sync(state, state_dir=None, dry_run=False):
    base = resolve_state_dir(state_dir)
    written = export_bundle_to_dir(state, base)
    units = render_systemd_units(state, base)
    unit_dir = (base / "systemd") if dry_run else pathlib.Path("/etc/systemd/system")
    unit_dir.mkdir(parents=True, exist_ok=True)
    for name, body in units.items():
        up = unit_dir / name
        up.write_text(body, encoding="utf-8")
        written.append(str(up))
    if not dry_run and shutil.which("systemctl"):
        _run(["systemctl", "daemon-reload"])
        for name in units:
            _run(["systemctl", "enable", "--now", name])
            _run(["systemctl", "restart", name])
        wg_src = base / "server" / "wireguard" / "wg0.conf"
        if "wireguard" in state["protocols"] and wg_src.exists() and shutil.which("wg-quick"):
            wg_dst = pathlib.Path("/etc/wireguard/wg0.conf")
            wg_dst.parent.mkdir(parents=True, exist_ok=True)
            wg_dst.write_text(wg_src.read_text(encoding="utf-8"), encoding="utf-8")
            _run(["systemctl", "enable", "--now", "wg-quick@wg0"])
            _run(["systemctl", "restart", "wg-quick@wg0"])
    return {"state_dir": str(base), "written": written, "units": list(units.keys())}


def deploy_vps(
    server_ip=None,
    domain=None,
    sni=None,
    protocols=None,
    profile=None,
    users=None,
    count=1,
    prefix="user",
    state_dir=None,
    dry_run=False,
    skip_install=False,
    provider=None,
    port_overrides=None,
):
    base = resolve_state_dir(state_dir)
    audit = inspect_vps(
        public_ip=server_ip,
        domain=domain,
        provider=provider,
        scan_snis=(sni is None and not dry_run),
        lookup_asn=(server_ip is None and not dry_run),
        check_ports=(not dry_run),
        profile_override=profile,
    )
    chosen_profile = profile or audit["recommended_profile"]
    chosen_sni = sni or audit["recommended_sni"]
    chosen_protocols = protocols if protocols is not None else audit["recommended_protocols"]
    cert_path = str(base / "certs" / "fullchain.pem")
    key_path = str(base / "certs" / "privkey.pem")
    state = create_deployment_state(
        server_ip=audit["public_ip"],
        domain=domain,
        sni=chosen_sni,
        protocols=chosen_protocols,
        profile=chosen_profile,
        users=users,
        count=count,
        prefix=prefix,
        port_overrides=port_overrides,
        cert_path=cert_path,
        key_path=key_path,
    )
    actions = []
    if not dry_run and not skip_install:
        actions.append(("bbr", enable_bbr(dry_run=False)))
        need_tls = any(p in state["protocols"] for p in ("trojan-tls", "vless-ws-cdn", "vless-xhttp-cdn", "hysteria2", "tuic"))
        if need_tls:
            actions.append(("tls", ensure_tls_cert(cert_path, key_path, cn=domain or chosen_sni, dry_run=False)))
        engines = sorted({PROTOCOL_SPECS[p]["engine"] for p in state["protocols"] if p in PROTOCOL_SPECS})
        for eng in engines:
            actions.append((f"install:{eng}", install_engine_binary(eng, dry_run=False)))
        actions.append(("firewall", open_firewall_ports(state, dry_run=False)))
    else:
        actions.append(("bbr", enable_bbr(dry_run=True)))
        actions.append(("firewall", open_firewall_ports(state, dry_run=True)))
    sync_res = save_and_sync(state, state_dir=base, dry_run=dry_run)
    return {
        "audit": audit,
        "state": state,
        "actions": actions,
        "sync": sync_res,
        "dry_run": dry_run,
    }


def add_users(usernames=None, count=None, prefix="user", state_dir=None, dry_run=False):
    state = load_state(state_dir)
    target = usernames if usernames is not None else (int(count) if count is not None else 1)
    added = add_users_to_state(state, target, prefix=prefix)
    sync_res = save_and_sync(state, state_dir=state_dir, dry_run=dry_run)
    bundles = [build_user_bundle(state, u) for u in added]
    return {"added": [u["name"] for u in added], "bundles": bundles, "sync": sync_res}


def remove_user(username, state_dir=None, dry_run=False):
    base = resolve_state_dir(state_dir)
    state = load_state(base)
    removed = remove_user_from_state(state, username)
    if not removed:
        return {"removed": False, "username": username}
    udir = base / "clients" / username
    if udir.exists():
        shutil.rmtree(udir, ignore_errors=True)
    sync_res = save_and_sync(state, state_dir=base, dry_run=dry_run)
    return {"removed": True, "username": username, "sync": sync_res}


def list_users(state_dir=None):
    state = load_state(state_dir)
    return {
        "server_ip": state["server_ip"],
        "domain": state.get("domain"),
        "profile": state["profile"],
        "protocols": state["protocols"],
        "ports": state["ports"],
        "users": [u["name"] for u in state["users"]],
    }


def export_users(username=None, state_dir=None):
    state = load_state(state_dir)
    if username:
        matches = [u for u in state["users"] if u["name"] == username]
        if not matches:
            raise ValueError(f"User not found: {username}")
        return [build_user_bundle(state, matches[0])]
    return [build_user_bundle(state, u) for u in state["users"]]


def server_status(state_dir=None):
    base = resolve_state_dir(state_dir)
    exists = (base / "state.json").exists()
    if not exists:
        return {"deployed": False, "state_dir": str(base)}
    state = load_state(base)
    units = list(render_systemd_units(state, base).keys())
    services = {}
    if shutil.which("systemctl"):
        for u in units:
            p = _run(["systemctl", "is-active", u])
            services[u] = (p.stdout or p.stderr or "unknown").strip()
    else:
        for u in units:
            services[u] = "systemctl-unavailable"
    return {
        "deployed": True,
        "state_dir": str(base),
        "profile": state["profile"],
        "server_ip": state["server_ip"],
        "protocols": state["protocols"],
        "ports": state["ports"],
        "user_count": len(state["users"]),
        "services": services,
    }


def uninstall_server(state_dir=None, dry_run=False):
    base = resolve_state_dir(state_dir)
    removed_units = []
    if (base / "state.json").exists():
        state = load_state(base)
        units = list(render_systemd_units(state, base).keys())
        for name in units:
            if not dry_run and shutil.which("systemctl"):
                _run(["systemctl", "disable", "--now", name])
                uf = pathlib.Path("/etc/systemd/system") / name
                if uf.exists():
                    uf.unlink()
            removed_units.append(name)
        if not dry_run and shutil.which("systemctl"):
            if "wireguard" in state["protocols"]:
                _run(["systemctl", "disable", "--now", "wg-quick@wg0"])
            _run(["systemctl", "daemon-reload"])
    if base.exists() and str(base) not in ("/", "/etc"):
        shutil.rmtree(base, ignore_errors=True)
    return {"uninstalled": True, "state_dir": str(base), "units": removed_units, "dry_run": dry_run}
