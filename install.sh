#!/usr/bin/env bash
set -euo pipefail

REPO_ZIP="https://github.com/v7lthronyx1/filternet/archive/refs/heads/main.zip"
VENV_DIR="${HOME}/.local/share/filternet/venv"
BIN_DIR="${HOME}/.local/bin"

printf "\n  FilterNet v2.0.0 — V7lthronyx Cross-Platform Installer\n\n"

if [ -n "${PREFIX:-}" ] && [[ "${PREFIX}" == *"com.termux"* ]]; then
    if ! command -v python3 >/dev/null 2>&1; then
        pkg update -y && pkg install -y python
    fi
    VENV_DIR="${PREFIX}/share/filternet-venv"
    BIN_DIR="${PREFIX}/bin"
fi

if ! command -v python3 >/dev/null 2>&1; then
    if [ "$(id -u)" -eq 0 ] && command -v apt-get >/dev/null 2>&1; then
        apt-get update -qq && apt-get install -y -qq python3 python3-venv python3-pip
    else
        printf "  Error: python3 (>= 3.9) is required. Install Python 3 and retry.\n" >&2
        exit 1
    fi
fi

mkdir -p "${VENV_DIR}" "${BIN_DIR}"

if ! python3 -m venv "${VENV_DIR}" >/dev/null 2>&1; then
    if [ "$(id -u)" -eq 0 ] && command -v apt-get >/dev/null 2>&1; then
        apt-get install -y -qq python3-venv python3-pip
        python3 -m venv "${VENV_DIR}"
    else
        printf "  Error: python3-venv is unavailable. Install python3-venv or use pipx.\n" >&2
        exit 1
    fi
fi

"${VENV_DIR}/bin/python" -m pip install --upgrade pip >/dev/null 2>&1 || true

if command -v git >/dev/null 2>&1; then
    "${VENV_DIR}/bin/pip" install --upgrade "git+https://github.com/v7lthronyx1/filternet.git"
else
    "${VENV_DIR}/bin/pip" install --upgrade "${REPO_ZIP}"
fi

ln -sf "${VENV_DIR}/bin/filternet" "${BIN_DIR}/filternet"

printf "\n  Installed successfully: %s/filternet\n" "${BIN_DIR}"
case ":${PATH}:" in
    *":${BIN_DIR}:"*) ;;
    *) printf "  Add to PATH: export PATH=\"%s:\$PATH\"\n" "${BIN_DIR}" ;;
esac
printf "  Launch interactive menu: filternet\n\n"
