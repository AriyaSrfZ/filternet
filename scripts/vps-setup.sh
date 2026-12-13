#!/usr/bin/env bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    printf "  Please run as root (sudo bash vps-setup.sh [options])\n" >&2
    exit 1
fi

REPO_ZIP="https://github.com/v7lthronyx1/filternet/archive/refs/heads/main.zip"
VENV_DIR="/opt/filternet-venv"

printf "\n  FilterNet v2.0.0 — One-Command Adaptive Iran VPS Setup (V7lthronyx)\n\n"

if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq python3 python3-venv python3-pip openssl curl unzip ca-certificates wireguard-tools >/dev/null 2>&1 || apt-get install -y -qq python3 python3-venv python3-pip openssl curl unzip ca-certificates
elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q python3 python3-pip openssl curl unzip ca-certificates wireguard-tools >/dev/null 2>&1 || dnf install -y -q python3 python3-pip openssl curl unzip ca-certificates
elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache python3 py3-pip openssl curl unzip ca-certificates wireguard-tools
fi

mkdir -p "${VENV_DIR}"
python3 -m venv "${VENV_DIR}"
"${VENV_DIR}/bin/python" -m pip install --upgrade pip >/dev/null 2>&1 || true

if [ -f "./pyproject.toml" ] && [ -d "./filternet" ]; then
    "${VENV_DIR}/bin/pip" install --no-deps --upgrade .
elif command -v git >/dev/null 2>&1; then
    "${VENV_DIR}/bin/pip" install --upgrade "git+https://github.com/v7lthronyx1/filternet.git"
else
    "${VENV_DIR}/bin/pip" install --upgrade "${REPO_ZIP}"
fi

ln -sf "${VENV_DIR}/bin/filternet" /usr/local/bin/filternet

/usr/local/bin/filternet server deploy "$@"
