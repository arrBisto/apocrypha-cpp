#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -eq 0 ]]; then
    APT_CMD="apt-get"
    PRIV_CMD=""
else
    if ! command -v sudo >/dev/null 2>&1; then
        echo "error: sudo is required when running as a non-root user." >&2
        exit 1
    fi
    APT_CMD="sudo apt-get"
    PRIV_CMD="sudo"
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
    git \
    libgmp-dev \
    libcapstone-dev \
    libunicorn-dev

if ! ${APT_CMD} install -y --no-install-recommends libsymengine-dev; then
    echo "libsymengine-dev unavailable via apt; building SymEngine v0.13.0 from source into /usr/local..."
    SYMENGINE_TMP="$(mktemp -d)"
    trap 'rm -rf "${SYMENGINE_TMP}"' EXIT
    git clone --depth 1 --branch v0.13.0 https://github.com/symengine/symengine.git "${SYMENGINE_TMP}/symengine"
    cmake -S "${SYMENGINE_TMP}/symengine" -B "${SYMENGINE_TMP}/build" -G Ninja \
        -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
        -DCMAKE_BUILD_TYPE=Release \
        -DBUILD_TESTS=OFF \
        -DBUILD_BENCHMARKS=OFF \
        -DBUILD_SHARED_LIBS=ON \
        -DWITH_SYMENGINE_THREAD_SAFE=ON \
        -DCMAKE_INSTALL_PREFIX=/usr/local
    cmake --build "${SYMENGINE_TMP}/build" --parallel
    ${PRIV_CMD} cmake --install "${SYMENGINE_TMP}/build"
    ${PRIV_CMD} ldconfig
fi

echo "apocrypha-verifierd dependencies installed successfully."
