#!/usr/bin/env sh
set -eu

REPO="Tanagon492547/crunx-cli"
INSTALL_DIR="${HOME}/.local/bin"

OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}:${ARCH}" in
  Linux:x86_64|Linux:amd64)
    TARGET="x86_64-unknown-linux-gnu"
    ;;
  Darwin:arm64|Darwin:aarch64)
    TARGET="aarch64-apple-darwin"
    ;;
  Darwin:x86_64)
    TARGET="x86_64-apple-darwin"
    ;;
  *)
    echo "[crux] Unsupported platform: ${OS} ${ARCH}" >&2
    exit 1
    ;;
esac

if [ -n "${CRUX_VERSION:-}" ]; then
  case "${CRUX_VERSION}" in
    v*) TAG="${CRUX_VERSION}" ;;
    *)  TAG="v${CRUX_VERSION}" ;;
  esac
else
  echo "[crux] Resolving latest release tag..."
  TAG="$(curl -fsSL -H 'User-Agent: crux-installer' "https://api.github.com/repos/${REPO}/releases/latest" \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
fi

if [ -z "${TAG}" ]; then
  echo "[crux] Could not determine release tag from GitHub." >&2
  exit 1
fi

ARCHIVE="crux-${TAG}-${TARGET}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "[crux] Downloading ${ARCHIVE}..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

EXPECTED="$(grep " ${ARCHIVE}$" "${TMP_DIR}/SHA256SUMS.txt" | awk '{print $1}' | head -n 1)"
if [ -z "${EXPECTED}" ]; then
  echo "[crux] Checksum entry for ${ARCHIVE} not found in SHA256SUMS.txt." >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
else
  echo "[crux] Warning: sha256sum/shasum not found; cannot verify checksum." >&2
  exit 1
fi

if [ "${ACTUAL}" != "${EXPECTED}" ]; then
  echo "[crux] SHA-256 mismatch! Expected ${EXPECTED}, got ${ACTUAL}." >&2
  exit 1
fi
echo "[crux] SHA-256 verified."

mkdir -p "${INSTALL_DIR}"
tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}"
cp "${TMP_DIR}/crux" "${INSTALL_DIR}/crux"
chmod 0755 "${INSTALL_DIR}/crux"

echo ""
echo "CRUX ${TAG} installed to ${INSTALL_DIR}/crux"
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo "Add ${INSTALL_DIR} to your PATH:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
echo "Quick Start:"
echo "  Standalone: crux init  ->  crux scan --diff"
echo "  Client PC : crux login http://<HOST_IP>:4815  ->  crux scan --diff"
echo "  Help      : crux help"
