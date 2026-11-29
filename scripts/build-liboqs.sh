#!/usr/bin/env bash
# Build and install the pinned liboqs release used by this demo.
# liboqs 0.16.0 is the release liboqs-python 0.16.0.2 loads.
# The tag is checked against a full commit so a moved tag fails the build.

set -euo pipefail

LIBOQS_TAG="0.16.0"
LIBOQS_COMMIT="5a1a854b0dc9f2141bdc771c555ee60c37950183"
LIBOQS_URL="https://github.com/open-quantum-safe/liboqs.git"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PREFIX="${1:-${OQS_INSTALL_PATH:-$ROOT/.local/liboqs}}"
JOBS="${JOBS:-$(nproc)}"

if ! command -v git >/dev/null || ! command -v cmake >/dev/null || ! command -v ninja >/dev/null; then
  echo "git, cmake, and ninja are required. On Debian/Ubuntu:" >&2
  echo "  sudo apt-get install -y build-essential cmake ninja-build libssl-dev git" >&2
  exit 1
fi

SRC="$(mktemp -d)"
cleanup() {
  rm -rf "$SRC"
}
trap cleanup EXIT

echo "Cloning liboqs ${LIBOQS_TAG} (${LIBOQS_COMMIT})"
git clone --depth 1 --branch "$LIBOQS_TAG" "$LIBOQS_URL" "$SRC/liboqs"
ACTUAL="$(git -C "$SRC/liboqs" rev-parse HEAD)"
if [[ "$ACTUAL" != "$LIBOQS_COMMIT" ]]; then
  echo "liboqs tag ${LIBOQS_TAG} resolved to ${ACTUAL}, expected ${LIBOQS_COMMIT}" >&2
  exit 1
fi

cmake -S "$SRC/liboqs" -B "$SRC/liboqs/build" -G Ninja \
  -DBUILD_SHARED_LIBS=ON \
  -DOQS_BUILD_ONLY_LIB=ON \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX="$PREFIX" \
  -DCMAKE_INSTALL_LIBDIR=lib \
  -DOQS_MINIMAL_BUILD="KEM_ml_kem_512;KEM_ml_kem_768;KEM_ml_kem_1024"

cmake --build "$SRC/liboqs/build" --parallel "$JOBS"
cmake --install "$SRC/liboqs/build"

if [[ ! -f "$PREFIX/lib/liboqs.so" ]]; then
  echo "expected shared library at $PREFIX/lib/liboqs.so" >&2
  exit 1
fi

echo "Installed liboqs ${LIBOQS_TAG} (${LIBOQS_COMMIT}) to ${PREFIX}"
echo "export OQS_INSTALL_PATH=${PREFIX}"
echo "export LD_LIBRARY_PATH=${PREFIX}/lib\${LD_LIBRARY_PATH:+:\$LD_LIBRARY_PATH}"
