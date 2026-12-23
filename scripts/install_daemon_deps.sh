#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -eq 0 ]]; then
    APT_CMD="apt-get"
else
    if ! command -v sudo >/dev/null 2>&1; then
        echo "error: sudo is required when running as a non-root user." >&2
        exit 1
    fi
    APT_CMD="sudo apt-get"
fi

if ! command -v apt-get >/dev/null 2>&1; then
    echo "error: apt-get not found. This script supports Debian, Ubuntu, and Kali Linux." >&2
    exit 1
fi

${APT_CMD} update
${APT_CMD} install -y --no-install-recommends \
    build-essential \
    pkg-config \
    cmake \
    ninja-build \
    libunicorn-dev \
    libcapstone-dev \
    libsymengine-dev

echo "apocrypha-verifierd dependencies installed successfully."
